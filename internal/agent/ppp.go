package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// PPP session spool written by the /etc/ppp/ip-up.d and ip-down.d hooks.
const (
	PPPLiveDir = "/run/vaslid/ppp"
	PPPDoneDir = "/run/vaslid/ppp-done"
)

// Hook scripts installed by the agent (static: no state is templated in).
const pppIPUp = `#!/bin/sh
# Managed by vaslid-agent: record PPP session for accounting.
case "$6" in vaslid-l2tp|vaslid-pptp) ;; *) exit 0 ;; esac
user=$(printf '%s' "$PEERNAME" | tr -cd 'A-Za-z0-9_')
iface=$(printf '%s' "$1" | tr -cd 'A-Za-z0-9')
mkdir -p /run/vaslid/ppp
printf '{"iface":"%s","user":"%s","remote":"%s","param":"%s","start":%s,"pid":"%s"}\n' "$iface" "$user" "$(printf '%s' "$5" | tr -cd '0-9.')" "$6" "$(date +%s)" "$(printf '%s' "$PPPD_PID" | tr -cd '0-9')" > "/run/vaslid/ppp/$iface.json.tmp"
mv "/run/vaslid/ppp/$iface.json.tmp" "/run/vaslid/ppp/$iface.json"
# Admission (fail-closed): the agent answers "ok" only for a user it may
# serve right now (not held by its byte lease, not blocked, known). No answer
# - agent down, curl missing - ends the session too: a stale chap-secrets
# file (disk full) must never let a held user in. The agent also shapes the
# session at once.
ans=""
command -v curl >/dev/null 2>&1 && ans=$(curl -s -m 3 -X POST "http://127.0.0.1:10086/ppp/up?iface=$iface&user=$user&proto=$6" 2>/dev/null)
if [ "$ans" != "ok" ]; then
  rm -f "/run/vaslid/ppp/$iface.json"
  pid=$(printf '%s' "$PPPD_PID" | tr -cd '0-9')
  [ -n "$pid" ] && kill "$pid" 2>/dev/null
fi
exit 0
`

// pppIPPreUp decides admission before pppd brings the interface up: pppd
// waits for /etc/ppp/ip-pre-up (Ubuntu runs ip-pre-up.d with run-parts), so
// a refused session never carries IP traffic. Real test (rc.15, disk full):
// with the decision only in ip-up, ~0.16 MB of a refused PPTP session got
// through in the milliseconds before the refusal. ip-up still checks again
// (second line, e.g. when an admin's ip-pre-up.local skips the .d scripts).
const pppIPPreUp = `#!/bin/sh
# Managed by vaslid-agent: admission before the PPP interface comes up.
case "$6" in vaslid-l2tp|vaslid-pptp) ;; *) exit 0 ;; esac
user=$(printf '%s' "$PEERNAME" | tr -cd 'A-Za-z0-9_')
iface=$(printf '%s' "$1" | tr -cd 'A-Za-z0-9')
ans=""
tip=$(printf '%s' "$5" | tr -cd '0-9.')
outer=$(printf '%s' "$REMOTE_NUMBER" | tr -cd '0-9.')
ppid=$(printf '%s' "$PPPD_PID" | tr -cd '0-9')
command -v curl >/dev/null 2>&1 && ans=$(curl -s -m 3 -X POST "http://127.0.0.1:10086/ppp/up?stage=pre&iface=$iface&user=$user&proto=$6&ip=$tip&outer=$outer&pid=$ppid" 2>/dev/null)
if [ "$ans" != "ok" ]; then
  # fail-closed: no answer (agent down, curl missing) refuses as well.
  # pppd handles the signal only after this script, then still brings the
  # interface up for a moment before it terminates (real node: ip-up ran
  # ~40 ms later): make the interface drop everything first. These qdiscs
  # belong to the interface and vanish with it.
  tc qdisc replace dev "$iface" root pfifo limit 0 2>/dev/null
  tc qdisc replace dev "$iface" ingress 2>/dev/null && tc filter replace dev "$iface" parent ffff: matchall action drop 2>/dev/null
  pid=$(printf '%s' "$PPPD_PID" | tr -cd '0-9')
  [ -n "$pid" ] && kill "$pid" 2>/dev/null
fi
exit 0
`

const pppIPDown = `#!/bin/sh
# Managed by vaslid-agent: final byte counters of a PPP session.
case "$6" in vaslid-l2tp|vaslid-pptp) ;; *) exit 0 ;; esac
iface=$(printf '%s' "$1" | tr -cd 'A-Za-z0-9')
mkdir -p /run/vaslid/ppp-done
if [ -f "/run/vaslid/ppp/$iface.json" ]; then
  printf '{"session":%s,"rx":%s,"tx":%s}\n' "$(cat /run/vaslid/ppp/$iface.json)" "$(printf '%s' "$BYTES_RCVD" | tr -cd '0-9')0" "$(printf '%s' "$BYTES_SENT" | tr -cd '0-9')0" > "/run/vaslid/ppp-done/$iface-$(date +%s%N).json"
  rm -f "/run/vaslid/ppp/$iface.json"
fi
`

// PPPSession is a live L2TP/PPTP session.
type PPPSession struct {
	Iface  string `json:"iface"`
	User   string `json:"user"`
	Remote string `json:"remote"`
	Param  string `json:"param"`
	Start  int64  `json:"start"`
	PID    string `json:"pid"`
}

func pppProto(param string) string {
	if param == "vaslid-pptp" {
		return contract.ProtoPPTP
	}
	return contract.ProtoL2TP
}

// RenderChapSecrets renders /etc/ppp/chap-secrets for L2TP and PPTP users.
func RenderChapSecrets(l2tp *contract.L2TPSpec, pptp *contract.PPTPSpec, blocked map[int64]bool) string {
	var b strings.Builder
	b.WriteString("# Managed by vaslid-agent. Do not edit.\n# client\tserver\tsecret\tIP addresses\n")
	if l2tp != nil {
		for _, u := range sortedUsers(l2tp.Users) {
			if !blocked[u.UserID] {
				fmt.Fprintf(&b, "\"%s\"\tvaslid-l2tp\t\"%s\"\t*\n", u.Name, u.Password)
			}
		}
	}
	if pptp != nil {
		for _, u := range sortedUsers(pptp.Users) {
			if !blocked[u.UserID] {
				fmt.Fprintf(&b, "\"%s\"\tvaslid-pptp\t\"%s\"\t*\n", u.Name, u.Password)
			}
		}
	}
	return b.String()
}

// RenderXL2TPD renders xl2tpd.conf and options.xl2tpd.
func RenderXL2TPD(s *contract.L2TPSpec) (conf, options string) {
	conf = fmt.Sprintf(`; Managed by vaslid-agent. Do not edit.
[global]
port = 1701
access control = no

[lns default]
ip range = %s
local ip = %s
require chap = yes
refuse pap = yes
require authentication = yes
name = vaslid-l2tp
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
`, s.Range, s.LocalIP)
	var b strings.Builder
	b.WriteString("# Managed by vaslid-agent. Do not edit.\nname vaslid-l2tp\nipparam vaslid-l2tp\n+mschap-v2\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nrequire-mschap-v2\nipcp-accept-local\nipcp-accept-remote\nnoccp\nauth\nmtu 1280\nmru 1280\nproxyarp\nnodefaultroute\nlcp-echo-failure 4\nlcp-echo-interval 30\nconnect-delay 5000\n")
	for _, d := range s.DNS {
		fmt.Fprintf(&b, "ms-dns %s\n", d)
	}
	return conf, b.String()
}

// pptpRemoteRange converts a-b dotted range into pptpd syntax per /24 block.
func pptpRemoteRange(r string) string {
	from, to, _ := strings.Cut(r, "-")
	fp, tp := strings.Split(from, "."), strings.Split(to, ".")
	if len(fp) != 4 || len(tp) != 4 {
		return r
	}
	f3, _ := strconv.Atoi(fp[2])
	t3, _ := strconv.Atoi(tp[2])
	f4, _ := strconv.Atoi(fp[3])
	t4, _ := strconv.Atoi(tp[3])
	parts := []string{}
	for c := f3; c <= t3; c++ {
		lo, hi := 1, 254
		if c == f3 {
			lo = f4
		}
		if c == t3 {
			hi = t4
		}
		parts = append(parts, fmt.Sprintf("%s.%s.%d.%d-%d", fp[0], fp[1], c, lo, hi))
	}
	return strings.Join(parts, ",")
}

// RenderPPTPD renders pptpd.conf and pptpd-options.
func RenderPPTPD(s *contract.PPTPSpec) (conf, options string) {
	// noipparam: pptpd otherwise passes "ipparam <client IP>" to pppd, which
	// overrides "ipparam vaslid-pptp" below; the accounting hook then ignored
	// every PPTP session (no usage, no shaping, no kick) on a real node.
	conf = fmt.Sprintf("# Managed by vaslid-agent. Do not edit.\noption /etc/ppp/pptpd-options\nnoipparam\nlocalip %s\nremoteip %s\n", s.LocalIP, pptpRemoteRange(s.Range))
	var b strings.Builder
	b.WriteString("# Managed by vaslid-agent. Do not edit.\nname vaslid-pptp\nipparam vaslid-pptp\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nrequire-mschap-v2\nrequire-mppe-128\nproxyarp\nnodefaultroute\nlock\nnobsdcomp\nnovj\nnovjccomp\nnologfd\nmtu 1400\nmru 1400\n")
	for _, d := range s.DNS {
		fmt.Fprintf(&b, "ms-dns %s\n", d)
	}
	return conf, b.String()
}

// PPPCollector accounts L2TP/PPTP sessions from the hook spool + interface counters.
type PPPCollector struct {
	Runner  Runner
	LiveDir string
	DoneDir string
	SysNet  string // /sys/class/net
	Proc    string // /proc (tests)
	Base    map[string][2]int64
}

func readCounter(path string) int64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return -1
	}
	v, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return v
}

func sessKey(s PPPSession) string { return s.Iface + "/" + strconv.FormatInt(s.Start, 10) }

// Live returns current PPP sessions.
func (p *PPPCollector) Live() []PPPSession {
	var out []PPPSession
	files, _ := filepath.Glob(filepath.Join(p.LiveDir, "*.json"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var s PPPSession
		if json.Unmarshal(b, &s) == nil && s.Iface != "" {
			out = append(out, s)
		}
	}
	return out
}

// Collect returns deltas per protocol and user, and live sessions.
func (p *PPPCollector) Collect(now time.Time) (map[string]map[int64][2]int64, []contract.Session) {
	deltas := map[string]map[int64][2]int64{contract.ProtoL2TP: {}, contract.ProtoPPTP: {}}
	add := func(proto string, uid, up, down int64) {
		if up < 0 || down < 0 || (up == 0 && down == 0) {
			return
		}
		d := deltas[proto][uid]
		deltas[proto][uid] = [2]int64{d[0] + up, d[1] + down}
	}
	// Finished sessions: final counters from pppd (bytes appended with a 0 by
	// the hook to guarantee a number; strip it).
	done, _ := filepath.Glob(filepath.Join(p.DoneDir, "*.json"))
	for _, f := range done {
		b, err := os.ReadFile(f)
		os.Remove(f)
		if err != nil {
			continue
		}
		var d struct {
			Session PPPSession `json:"session"`
			RX      int64      `json:"rx"`
			TX      int64      `json:"tx"`
		}
		if json.Unmarshal(b, &d) != nil {
			continue
		}
		rx, tx := d.RX/10, d.TX/10
		uid, ok := contract.ParseUserEmail(d.Session.User)
		k := sessKey(d.Session)
		prev := p.Base[k]
		delete(p.Base, k)
		if ok {
			add(pppProto(d.Session.Param), uid, rx-prev[0], tx-prev[1])
		}
	}
	var sessions []contract.Session
	for _, s := range p.Live() {
		uid, ok := contract.ParseUserEmail(s.User)
		if !ok {
			continue
		}
		rx := readCounter(filepath.Join(p.SysNet, s.Iface, "statistics", "rx_bytes"))
		tx := readCounter(filepath.Join(p.SysNet, s.Iface, "statistics", "tx_bytes"))
		if rx < 0 || tx < 0 {
			continue // interface gone; ip-down will report the final counters
		}
		k := sessKey(s)
		prev := p.Base[k]
		p.Base[k] = [2]int64{rx, tx}
		add(pppProto(s.Param), uid, rx-prev[0], tx-prev[1])
		sessions = append(sessions, contract.Session{UserID: uid, Protocol: pppProto(s.Param), DeviceKey: "ppp:" + s.Iface, RemoteIP: s.Remote, StartedAt: s.Start})
	}
	return deltas, sessions
}

// Kick terminates PPP sessions of a user (optionally one device).
func (p *PPPCollector) Kick(ctx context.Context, uid int64, proto, deviceKey string) {
	for _, s := range p.Live() {
		if s.User != contract.UserEmail(uid) || (proto != "" && pppProto(s.Param) != proto) || (deviceKey != "" && deviceKey != "ppp:"+s.Iface) {
			continue
		}
		// a session file can outlive its pppd (killed without ip-down); its
		// PID may belong to another process by now: only signal a pppd
		if s.PID != "" && p.isPPPD(s.PID) {
			p.Runner.Run(ctx, "kill", "-TERM", s.PID)
		}
	}
}

// isPPPD reports whether pid is a running pppd (/proc/<pid>/comm).
func (p *PPPCollector) isPPPD(pid string) bool {
	if _, err := strconv.Atoi(pid); err != nil {
		return false
	}
	proc := p.Proc
	if proc == "" {
		proc = "/proc"
	}
	b, err := os.ReadFile(filepath.Join(proc, pid, "comm"))
	return err == nil && strings.TrimSpace(string(b)) == "pppd"
}
