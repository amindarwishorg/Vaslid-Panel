package agent

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Per-connection cut-off for Xray.
//
// Xray's API can remove a user from an inbound but cannot close that user's
// open connections, and its online list (GetStatsOnlineIpList) gives source
// IPs without ports. Closing every socket from such an IP also dropped other
// users behind the same address (NAT, mobile carrier). Xray's access log
// records, for every accepted connection, the client's address and port and
// the user ("from tcp:1.2.3.4:5678 accepted tcp:… [in >> out] email: u7.vless").
// The agent points the access log at a file in tmpfs (RAM, root only, never on
// disk), reads it continuously, keeps only "client ip:port -> user" for live
// connections and truncates the file, so destinations are not kept. A cut then
// closes exactly that user's TCP connections; when the mapping is missing (a
// line lost at truncation) it falls back to the source IP and says so.

// XrayAccessLog is the access log file (tmpfs).
var XrayAccessLog = "/run/vaslid/xray/access.log" // a variable for tests

const (
	xrayConnReadEvery = 200 * time.Millisecond
	xrayConnMaxLog    = 1 << 20 // truncate the file beyond this
	xrayConnPrune     = 30 * time.Second
	xrayKillBatch     = 64 // connections per `ss -K` call
)

var xrayAccessRe = regexp.MustCompile(`from (?:tcp:)?(\[[0-9A-Fa-f:.]+\]|[0-9.]+):(\d+) accepted .* email: (\S+)`)

// xrayAccessTagRe reads the inbound tag of an access log line
// ("[in-tag >> out-tag]" or "[in-tag -> out-tag]").
var xrayAccessTagRe = regexp.MustCompile(`\[([A-Za-z0-9_.:-]+) (?:>>|->) `)

type xrayConn struct {
	uid  int64
	did  int64  // app device credential (0 = the user's own credential)
	tag  string // inbound tag ("" = unknown)
	seen time.Time
}

// xrayConnTracker maps live client connections (ip|port) to users.
type xrayConnTracker struct {
	mu       sync.Mutex
	path     string
	off      int64
	conns    map[string]xrayConn
	prunedAt time.Time
}

func newXrayConnTracker(path string) *xrayConnTracker {
	return &xrayConnTracker{path: path, conns: map[string]xrayConn{}}
}

// canonIP is the tracker's address form: brackets removed and IPv4-mapped
// IPv6 (::ffff:a.b.c.d, how `ss` shows dual-stack sockets) as plain IPv4, so
// log lines, `ss` output and online lists compare equal. Real test (rc.17):
// without it every prune dropped the mapping of connections older than 10 s,
// and long downloads survived a cut-off.
func canonIP(s string) string {
	s = NormalizeIP(strings.Trim(strings.TrimSpace(s), "[]"))
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
		return ip.String()
	}
	return s
}

// parseXrayAccess extracts (ip, port, uid) from access log lines. Lines
// without a usable client port (port 0: the address came from an
// X-Forwarded-For header) or without a user are skipped.
func parseXrayAccess(b []byte, now time.Time, into map[string]xrayConn) {
	for _, line := range strings.Split(string(b), "\n") {
		m := xrayAccessRe.FindStringSubmatch(line)
		if m == nil || m[2] == "0" {
			continue
		}
		uid, _, did, ok := contract.ParseCred(m[3])
		if !ok {
			continue
		}
		tag := ""
		if t := xrayAccessTagRe.FindStringSubmatch(line); t != nil {
			tag = t[1]
		}
		into[canonIP(m[1])+"|"+m[2]] = xrayConn{uid: uid, did: did, tag: tag, seen: now}
	}
}

// read consumes new log lines; truncates the file once it is large.
func (t *xrayConnTracker) read() {
	f, err := os.OpenFile(t.path, os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if st.Size() < t.off { // truncated or recreated (xray restart)
		t.off = 0
	}
	if st.Size() == t.off {
		return
	}
	buf := make([]byte, st.Size()-t.off)
	n, _ := f.ReadAt(buf, t.off)
	buf = buf[:n]
	// only complete lines; a partial last line is read next time
	if i := strings.LastIndexByte(string(buf), '\n'); i >= 0 {
		buf = buf[:i+1]
	} else {
		return
	}
	parseXrayAccess(buf, time.Now(), t.conns)
	t.off += int64(len(buf))
	if t.off >= xrayConnMaxLog {
		// lines appended between the read and the truncation are lost; the
		// cut falls back to the source IP for such connections
		if rest, err := io.ReadAll(io.NewSectionReader(f, t.off, 1<<20)); err == nil && len(rest) > 0 {
			if i := strings.LastIndexByte(string(rest), '\n'); i >= 0 {
				parseXrayAccess(rest[:i+1], time.Now(), t.conns)
			}
		}
		f.Truncate(0)
		t.off = 0
	}
}

// prune drops connections that are no longer established (live = the set of
// "ip|port" client addresses of established TCP connections to xray).
func (t *xrayConnTracker) prune(live map[string]bool, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, c := range t.conns {
		if !live[k] && now.Sub(c.seen) > 10*time.Second {
			delete(t.conns, k)
		}
	}
	t.prunedAt = now
}

// of returns the "ip|port" keys of the given users' known connections
// (optionally only from one IP).
func (t *xrayConnTracker) of(uids map[int64]bool, onlyIP string) []string {
	return t.ofTags(uids, onlyIP, nil)
}

// ofTags is of limited to connections accepted by the given inbounds
// (tags nil = every inbound; a connection with an unknown tag never
// matches a tag filter).
func (t *xrayConnTracker) ofTags(uids map[int64]bool, onlyIP string, tags map[string]bool) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []string
	for k, c := range t.conns {
		if tags != nil && !tags[c.tag] {
			continue
		}
		// an IP kick (onlyIP) is for the user's own credential: a device
		// credential (W-16, external devices v1.5.0) behind the same address
		// is another device and keeps its connections
		if uids[c.uid] && (onlyIP == "" || (strings.HasPrefix(k, onlyIP+"|") && c.did == 0)) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// ofDevices returns the connections of the given device credentials.
func (t *xrayConnTracker) ofDevices(dids map[int64]bool) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []string
	for k, c := range t.conns {
		if c.did > 0 && dids[c.did] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// otherCredFrom reports a known connection from ip of a credential other
// than the given devices (another user, or the user's own or another
// device's credential).
func (t *xrayConnTracker) otherCredFrom(ip string, dids map[int64]bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, c := range t.conns {
		if strings.HasPrefix(k, ip+"|") && (c.did == 0 || !dids[c.did]) {
			return true
		}
	}
	return false
}

// owners returns the users with a known connection from ip.
// devicesAt reports whether a device credential of uid has a connection
// from ip.
func (t *xrayConnTracker) devicesAt(ip string, uid int64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, c := range t.conns {
		if c.uid == uid && c.did > 0 && strings.HasPrefix(k, ip+"|") {
			return true
		}
	}
	return false
}

func (t *xrayConnTracker) owners(ip string) map[int64]bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[int64]bool{}
	for k, c := range t.conns {
		if strings.HasPrefix(k, ip+"|") {
			out[c.uid] = true
		}
	}
	return out
}

// runXrayConnTracker reads the access log until ctx ends and prunes the map
// against the established connections every xrayConnPrune.
func (a *Agent) runXrayConnTracker(ctx context.Context) {
	tick := time.NewTicker(xrayConnReadEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			a.xconn.read()
			if time.Since(a.xconn.prunedAt) >= xrayConnPrune {
				a.xconn.prune(a.xrayEstablished(ctx), time.Now())
			}
		}
	}
}

// xrayEstablished returns "ip|port" of the clients connected to xray's
// inbound ports (one `ss` call).
func (a *Agent) xrayEstablished(ctx context.Context) map[string]bool {
	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	out := map[string]bool{}
	if st == nil || st.Xray == nil {
		return out
	}
	ports := map[string]bool{}
	for _, ib := range st.Xray.Inbounds {
		ports[strconv.Itoa(ib.Port)] = true
	}
	raw, err := a.Runner.Run(ctx, "ss", "-tnH", "state", "established")
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(raw), "\n") {
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		local, peer := f[len(f)-2], f[len(f)-1]
		if i := strings.LastIndexByte(local, ':'); i < 0 || !ports[local[i+1:]] {
			continue
		}
		i := strings.LastIndexByte(peer, ':')
		if i < 0 {
			continue
		}
		out[canonIP(peer[:i])+"|"+peer[i+1:]] = true
	}
	return out
}

// killXrayUsers closes the given users' xray connections: precisely by
// client ip:port where known; for source IPs of these users without a known
// connection (fallbackIPs, e.g. from xray's online list) the whole IP is
// closed, but only when no other user is known to be connected from it.
func (a *Agent) killXrayUsers(ctx context.Context, spec *contract.XraySpec, uids []int64, onlyIP string, fallbackIPs []string) {
	if a.Cfg.DryRun || spec == nil || len(spec.Inbounds) == 0 || len(uids) == 0 {
		return
	}
	want := map[int64]bool{}
	for _, u := range uids {
		want[u] = true
	}
	if onlyIP != "" {
		onlyIP = canonIP(onlyIP)
	}
	conns := a.xconn.of(want, onlyIP)
	precise := len(conns)
	covered := map[string]bool{}
	for _, k := range conns {
		covered[k[:strings.LastIndexByte(k, '|')]] = true
	}
	ports := make([]int, 0, len(spec.Inbounds))
	seenPort := map[int]bool{}
	for _, ib := range spec.Inbounds {
		if !seenPort[ib.Port] {
			seenPort[ib.Port] = true
			ports = append(ports, ib.Port)
		}
	}
	sort.Ints(ports)
	for len(conns) > 0 {
		n := min(len(conns), xrayKillBatch)
		args := []string{"-K", "-t", "("}
		for i, k := range conns[:n] {
			if i > 0 {
				args = append(args, "or")
			}
			j := strings.LastIndexByte(k, '|')
			ip, port := k[:j], k[j+1:]
			if strings.Contains(ip, ":") {
				ip = "[" + ip + "]"
			}
			args = append(args, "(", "dst", ip, "and", "dport", "=", ":"+port, ")")
		}
		args = append(args, ")", "and", "(")
		for i, p := range ports {
			if i > 0 {
				args = append(args, "or")
			}
			args = append(args, "sport", "=", ":"+strconv.Itoa(p))
		}
		args = append(args, ")")
		a.Runner.Run(ctx, "ss", args...)
		conns = conns[n:]
	}
	// still online after the precise cut (a connection whose log line was
	// lost): those IPs are not covered after all
	if precise > 0 {
		still := a.xrayLiveIPs(ctx, &contract.NodeState{Xray: spec}, uids)
		for _, ip := range still {
			delete(covered, canonIP(ip))
		}
		fallbackIPs = append(fallbackIPs, still...)
	}
	var fb []string
	seenFB := map[string]bool{}
	for _, ip := range fallbackIPs {
		ip = canonIP(ip)
		if ip == "" || covered[ip] || seenFB[ip] || (onlyIP != "" && ip != onlyIP) {
			continue
		}
		seenFB[ip] = true
		others := a.xconn.owners(ip)
		shared := false
		for u := range others {
			if !want[u] {
				shared = true
			}
		}
		if onlyIP != "" {
			for u := range want {
				if a.xconn.devicesAt(ip, u) {
					shared = true // the user's device credential there stays
				}
			}
		}
		if shared {
			// the unknown connection of this user would take another user's
			// (or another device's) connections with it; the next
			// collection's sweep retries
			a.Log.Info("xray cut: no known connection of the user from a shared IP; other users kept", "ip", ip)
			continue
		}
		fb = append(fb, ip)
	}
	if len(fb) > 0 {
		a.Log.Info("xray cut by source IP (connection not in the access log)", "ips", len(fb))
		a.KillXraySockets(ctx, spec, fb)
	}
}

// xrayDevicesGone: app device credentials (W-16) that before had and after
// no longer has (device revoked or signed out), whose user after still
// serves; a user leaving entirely is cut by killXrayUsers.
func xrayDevicesGone(before, after *contract.XraySpec) (dids map[int64]bool, emails []string) {
	keep := map[int64]bool{}
	served := map[int64]bool{}
	for _, ib := range after.Inbounds {
		for _, u := range ib.Users {
			served[u.UserID] = true
			if u.Device > 0 {
				keep[u.Device] = true
			}
		}
	}
	seen := map[string]bool{}
	for _, ib := range before.Inbounds {
		for _, u := range ib.Users {
			if u.Device > 0 && !keep[u.Device] && served[u.UserID] {
				if dids == nil {
					dids = map[int64]bool{}
				}
				dids[u.Device] = true
				if e := u.Email(ib.Protocol); !seen[e] {
					seen[e] = true
					emails = append(emails, e)
				}
			}
		}
	}
	sort.Strings(emails)
	return dids, emails
}

// xrayEmailsLiveIPs: the online source IPs of the given xray emails (read
// before the credentials leave the inbounds).
func (a *Agent) xrayEmailsLiveIPs(ctx context.Context, emails []string) []string {
	var out []string
	for _, e := range emails {
		ips, err := xrayOnlineIPs(ctx, XrayAPIPort, e)
		if err != nil {
			continue
		}
		for ip := range ips {
			out = append(out, NormalizeIP(ip))
		}
	}
	sort.Strings(out)
	return out
}

// killXrayDevices closes the connections of revoked app device credentials
// (W-16): by client ip:port from the access log, then by source IP for a
// connection whose log line was lost — only when no other credential (the
// user's own link, another device, another user) has a known connection
// from that IP. The user's other devices and links stay up.
func (a *Agent) killXrayDevices(ctx context.Context, spec *contract.XraySpec, dids map[int64]bool, liveIPs []string) {
	if a.Cfg.DryRun || spec == nil || len(dids) == 0 {
		return
	}
	conns := a.xconn.ofDevices(dids)
	covered := map[string]bool{}
	ports := []int{}
	seenPort := map[int]bool{}
	for _, ib := range spec.Inbounds {
		if !seenPort[ib.Port] {
			seenPort[ib.Port] = true
			ports = append(ports, ib.Port)
		}
	}
	sort.Ints(ports)
	n0 := len(conns)
	for len(conns) > 0 {
		n := min(len(conns), xrayKillBatch)
		args := []string{"-K", "-t", "("}
		for i, k := range conns[:n] {
			if i > 0 {
				args = append(args, "or")
			}
			j := strings.LastIndexByte(k, '|')
			ip, port := k[:j], k[j+1:]
			covered[ip] = true
			if strings.Contains(ip, ":") {
				ip = "[" + ip + "]"
			}
			args = append(args, "(", "dst", ip, "and", "dport", "=", ":"+port, ")")
		}
		args = append(args, ")", "and", "(")
		for i, p := range ports {
			if i > 0 {
				args = append(args, "or")
			}
			args = append(args, "sport", "=", ":"+strconv.Itoa(p))
		}
		args = append(args, ")")
		a.Runner.Run(ctx, "ss", args...)
		conns = conns[n:]
	}
	var fb []string
	seen := map[string]bool{}
	for _, ip := range liveIPs {
		ip = canonIP(ip)
		if ip == "" || covered[ip] || seen[ip] {
			continue
		}
		seen[ip] = true
		if a.xconn.otherCredFrom(ip, dids) {
			a.Log.Info("xray device cut: no known connection of the device from a shared IP; other credentials kept", "ip", ip)
			continue
		}
		fb = append(fb, ip)
	}
	if len(fb) > 0 {
		a.KillXraySockets(ctx, spec, fb)
	}
	a.Log.Info("xray: connections of revoked app devices closed", "devices", len(dids), "connections", n0, "by_ip", len(fb))
}

// killXrayScoped closes the connections of users that a new state removed
// from some inbounds only (they keep the others): per inbound, the users'
// connections accepted by that inbound, by client ip:port. Connections
// whose log line was lost are left to the client (the inbound no longer
// accepts the user, so a reconnect fails); other inbounds of the same user
// are never touched.
func (a *Agent) killXrayScoped(ctx context.Context, spec *contract.XraySpec, removed map[string][]int64) {
	if a.Cfg.DryRun || spec == nil || len(removed) == 0 {
		return
	}
	port := map[string]int{}
	for _, ib := range spec.Inbounds {
		port[ib.Tag] = ib.Port
	}
	for tag, uids := range removed {
		want := map[int64]bool{}
		for _, u := range uids {
			want[u] = true
		}
		conns := a.xconn.ofTags(want, "", map[string]bool{tag: true})
		p, ok := port[tag]
		a.Log.Info("xray: closing connections on an inbound the users may no longer use", "inbound", tag, "users", uids, "connections", len(conns))
		if !ok || len(conns) == 0 {
			continue
		}
		for len(conns) > 0 {
			n := min(len(conns), xrayKillBatch)
			args := []string{"-K", "-t", "("}
			for i, k := range conns[:n] {
				if i > 0 {
					args = append(args, "or")
				}
				j := strings.LastIndexByte(k, '|')
				ip, cport := k[:j], k[j+1:]
				if strings.Contains(ip, ":") {
					ip = "[" + ip + "]"
				}
				args = append(args, "(", "dst", ip, "and", "dport", "=", ":"+cport, ")")
			}
			args = append(args, ")", "and", "sport", "=", ":"+strconv.Itoa(p))
			a.Runner.Run(ctx, "ss", args...)
			conns = conns[n:]
		}
	}
}

// xrayInboundsLeft: per inbound tag, users of before that after no longer
// has on that inbound but still serves on another inbound.
func xrayInboundsLeft(before, after *contract.XraySpec) map[string][]int64 {
	nowOn := map[string]map[int64]bool{}
	served := map[int64]bool{}
	for _, ib := range after.Inbounds {
		m := map[int64]bool{}
		for _, u := range ib.Users {
			m[u.UserID] = true
			served[u.UserID] = true
		}
		nowOn[ib.Tag] = m
	}
	out := map[string][]int64{}
	for _, ib := range before.Inbounds {
		for _, u := range ib.Users {
			if served[u.UserID] && !nowOn[ib.Tag][u.UserID] {
				out[ib.Tag] = append(out[ib.Tag], u.UserID)
			}
		}
	}
	return out
}

// ensureXrayAccessDir creates the root-only tmpfs directory of the access
// log before xray starts.
func ensureXrayAccessDir(sys func(string) string) {
	d := sys(filepath.Dir(XrayAccessLog))
	os.MkdirAll(d, 0o700)
	os.Chmod(d, 0o700)
}

// ParseXrayAccessConns returns "ip|port" -> user id of the connections in
// access log text (for tests against a real xray).
func ParseXrayAccessConns(b []byte) map[string]int64 {
	m := map[string]xrayConn{}
	parseXrayAccess(b, time.Now(), m)
	out := make(map[string]int64, len(m))
	for k, c := range m {
		out[k] = c.uid
	}
	return out
}

// snapshotKeys returns the known "ip|port" keys.
func (t *xrayConnTracker) snapshotKeys() map[string]bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]bool, len(t.conns))
	for k := range t.conns {
		out[k] = true
	}
	return out
}
