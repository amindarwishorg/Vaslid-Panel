package agent

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

func swanStr(s string) string {
	// swanctl strings: double-quoted, backslash and quote escaped. Values were
	// validated upstream (PSK charset, usernames u<ID>, alnum passwords).
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// RenderSwanctl renders /etc/swanctl/conf.d/vaslid.conf for every IPsec based core.
func RenderSwanctl(s *contract.StrongSwanSpec, blocked map[int64]bool) string {
	var b strings.Builder
	b.WriteString("# Managed by vaslid-agent. Do not edit.\nconnections {\n")
	pools := []string{}
	if k := s.IKEv2; k != nil {
		local := "    local {\n      auth = pubkey\n      certs = vaslid-ikev2.pem\n      id = " + swanStr(k.ServerID) + "\n    }\n"
		if k.Mode == "psk" {
			local = "    local {\n      auth = psk\n      id = " + swanStr(k.ServerID) + "\n    }\n"
		}
		fmt.Fprintf(&b, `  vaslid-ikev2 {
    version = 2
    proposals = aes256gcm16-prfsha384-ecp384,aes256gcm16-prfsha256-ecp256,aes256-sha256-modp2048,aes128-sha256-modp2048,aes256-sha1-modp2048,default
    pools = vaslid-ikev2-pool
    send_cert = always
    unique = never
    fragmentation = yes
    encap = yes
    dpd_delay = 30s
    rekey_time = 0s
%s    remote {
      auth = eap-mschapv2
      eap_id = %%any
    }
    children {
      vaslid-ikev2 {
        local_ts = 0.0.0.0/0
        esp_proposals = aes256gcm16,aes128gcm16,aes256-sha256,aes128-sha256,aes256-sha1,default
        dpd_action = clear
        rekey_time = 0s
      }
    }
  }
`, local)
		if k.Mode == "cert" && k.PSK != "" {
			// Optional second connection for clients that only support PSK + EAP.
			fmt.Fprintf(&b, `  vaslid-ikev2-psk {
    version = 2
    proposals = aes256gcm16-prfsha256-ecp256,aes256-sha256-modp2048,aes128-sha256-modp2048,default
    pools = vaslid-ikev2-pool
    unique = never
    fragmentation = yes
    encap = yes
    dpd_delay = 30s
    local {
      auth = psk
      id = %s
    }
    remote {
      auth = eap-mschapv2
      eap_id = %%any
    }
    children {
      vaslid-ikev2-psk {
        local_ts = 0.0.0.0/0
        esp_proposals = aes256gcm16,aes256-sha256,aes128-sha256,default
        dpd_action = clear
      }
    }
  }
`, swanStr("psk."+k.ServerID))
		}
		pools = append(pools, fmt.Sprintf("  vaslid-ikev2-pool {\n    addrs = %s\n    dns = %s\n  }\n", k.Pool, strings.Join(k.DNS, ",")))
	}
	if x := s.XAuth; x != nil {
		fmt.Fprintf(&b, `  vaslid-xauth {
    version = 1
    proposals = aes256-sha256-modp2048,aes256-sha1-modp2048,aes128-sha1-modp2048,aes256-sha1-modp1024,aes128-sha1-modp1024,3des-sha1-modp1024,default
    pools = vaslid-xauth-pool
    unique = never
    encap = yes
    dpd_delay = 30s
    local {
      auth = psk
    }
    remote {
      auth = psk
    }
    remote-xauth {
      auth = xauth
    }
    children {
      vaslid-xauth {
        local_ts = 0.0.0.0/0
        esp_proposals = aes256-sha256,aes256-sha1,aes128-sha1,3des-sha1,default
        dpd_action = clear
      }
    }
  }
`)
		pools = append(pools, fmt.Sprintf("  vaslid-xauth-pool {\n    addrs = %s\n    dns = %s\n  }\n", x.Pool, strings.Join(x.DNS, ",")))
	}
	if s.L2TP != nil {
		b.WriteString(`  vaslid-l2tp {
    version = 1
    proposals = aes256-sha1-modp2048,aes128-sha1-modp2048,aes256-sha1-modp1024,aes128-sha1-modp1024,3des-sha1-modp1024,default
    unique = never
    encap = yes
    local {
      auth = psk
    }
    remote {
      auth = psk
    }
    children {
      vaslid-l2tp {
        mode = transport
        local_ts = dynamic[udp/1701]
        remote_ts = dynamic[udp]
        esp_proposals = aes256-sha1,aes128-sha1,3des-sha1,default
        dpd_action = clear
      }
    }
  }
`)
	}
	b.WriteString("}\n\npools {\n")
	for _, p := range pools {
		b.WriteString(p)
	}
	b.WriteString("}\n\nsecrets {\n")
	n := 0
	if k := s.IKEv2; k != nil {
		if k.Mode == "psk" {
			fmt.Fprintf(&b, "  ike-ikev2 {\n    id = %s\n    secret = %s\n  }\n", swanStr(k.ServerID), swanStr(k.PSK))
		} else if k.PSK != "" {
			fmt.Fprintf(&b, "  ike-ikev2psk {\n    id = %s\n    secret = %s\n  }\n", swanStr("psk."+k.ServerID), swanStr(k.PSK))
		}
		if k.Mode == "cert" {
			b.WriteString("  private-ikev2 {\n    file = vaslid-ikev2.pem\n  }\n")
		}
		for _, u := range sortedUsers(k.Users) {
			if blocked[u.UserID] {
				continue
			}
			n++
			// The section name is the secret's unique id in charon: per user,
			// so a held user's secret can be unloaded from memory (VICI
			// unload-shared) even when this file cannot be rewritten.
			fmt.Fprintf(&b, "  %s {\n    id = %s\n    secret = %s\n  }\n", SwanSecretID("eap", u.UserID), swanStr(u.Name), swanStr(u.Password))
		}
	}
	psks := map[string]bool{}
	if x := s.XAuth; x != nil {
		psks[x.PSK] = true
		for _, u := range sortedUsers(x.Users) {
			if blocked[u.UserID] {
				continue
			}
			n++
			fmt.Fprintf(&b, "  %s {\n    id = %s\n    secret = %s\n  }\n", SwanSecretID("xauth", u.UserID), swanStr(u.Name), swanStr(u.Password))
		}
	}
	if s.L2TP != nil {
		psks[s.L2TP.PSK] = true
	}
	keys := make([]string, 0, len(psks))
	for k := range psks {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		fmt.Fprintf(&b, "  ike-v1psk-%d {\n    secret = %s\n  }\n", i, swanStr(k))
	}
	b.WriteString("}\n")
	return b.String()
}

// SwanSecretID is the swanctl section name (= charon's unique id) of a
// user's EAP or XAuth secret.
func SwanSecretID(kind string, uid int64) string { return kind + "-u" + strconv.FormatInt(uid, 10) }

func sortedUsers(us []contract.PassUser) []contract.PassUser {
	out := append([]contract.PassUser(nil), us...)
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out
}

// ---- runtime SA parsing ----

var (
	saHeadRe   = regexp.MustCompile(`^(\S+): #(\d+), (\w+), IKEv(\d)`)
	saRemoteRe = regexp.MustCompile(`^\s+remote\s+'([^']*)'\s+@\s+([^\[\s]+)\[\d+\](?:\s+(EAP|XAuth):\s+'([^']+)')?(?:\s+\[([0-9a-fA-F.:]+)\])?\s*$`)
	userIDRe   = regexp.MustCompile(`^u[0-9]{1,18}$`)
	saEstRe    = regexp.MustCompile(`^\s+established (\d+)s ago`)
	saLocalRe  = regexp.MustCompile(`^\s+local\s+'[^']*'\s+@\s+([^\[\s]+)\[\d+\]`)
	childHead  = regexp.MustCompile(`^\s+(\S+): #(\d+), reqid \d+, (\w+)`)
	childBytes = regexp.MustCompile(`^\s+(in|out)\s+([0-9a-f]+)[^,]*,\s+(\d+) bytes`)
	childInst  = regexp.MustCompile(`installed (\d+)s ago`)
)

// IKESA is a parsed IKE SA with its children counters.
type IKESA struct {
	Conn      string
	ID        int
	State     string
	RemoteIP  string
	Identity  string // authenticated user identity (EAP / XAuth, else the IKE ID)
	VirtualIP string
	LocalIP   string // node address the client dialed (IP pool ingress check)
	Children  []ChildSA
	Age       int64
}

// ChildSA carries byte counters of one child SA.
type ChildSA struct {
	ID     int
	State  string
	SPIIn  string
	In     int64
	Out    int64
	AgeSec int64
}

// ParseListSAs parses `swanctl --list-sas` output (also the SA blocks that
// `swanctl --monitor-sa` prints for every event).
//
// The user identity: swanctl prints "EAP: 'u7'" (or "XAuth: 'u7'") only when
// the EAP/XAuth identity differs from the IKE identity. Phones configured by
// the panel profiles (iOS LocalIdentifier, strongSwan app, Windows) use the
// username as IKE identity too, so the line is just "remote 'u7' @ ...".
// Found on a real node: such sessions were invisible, so their traffic was
// never charged, device limits ignored them and kicks missed them. When the
// EAP/XAuth field is absent the EAP/XAuth identity equals the IKE identity,
// which is therefore the authenticated user.
func ParseListSAs(out []byte) []IKESA {
	var res []IKESA
	var cur *IKESA
	var child *ChildSA
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		l := sc.Text()
		if m := saHeadRe.FindStringSubmatch(l); m != nil && !strings.HasPrefix(l, " ") {
			if cur != nil {
				if child != nil {
					cur.Children = append(cur.Children, *child)
					child = nil
				}
				res = append(res, *cur)
			}
			id, _ := strconv.Atoi(m[2])
			cur = &IKESA{Conn: m[1], ID: id, State: m[3]}
			continue
		}
		if cur == nil {
			continue
		}
		if child == nil {
			if m := saRemoteRe.FindStringSubmatch(l); m != nil {
				cur.RemoteIP, cur.VirtualIP = m[2], m[5]
				// only the EAP/XAuth identity (u<id>); the IKE ID is the
				// client's choice and never an identity
				cur.Identity = ""
				switch {
				case m[4] != "":
					if userIDRe.MatchString(m[4]) {
						cur.Identity = m[4]
					}
				case swanProto(cur.Conn) != "" && userIDRe.MatchString(m[1]):
					cur.Identity = m[1] // EAP/XAuth identity equal to the IKE ID (see viciSAs)
				}
				continue
			}
			if m := saEstRe.FindStringSubmatch(l); m != nil {
				cur.Age, _ = strconv.ParseInt(m[1], 10, 64)
				continue
			}
			if m := saLocalRe.FindStringSubmatch(l); m != nil {
				cur.LocalIP = m[1]
				continue
			}
		}
		if m := childHead.FindStringSubmatch(l); m != nil {
			if child != nil {
				cur.Children = append(cur.Children, *child)
			}
			id, _ := strconv.Atoi(m[2])
			child = &ChildSA{ID: id, State: m[3]}
			continue
		}
		if child != nil {
			if m := childBytes.FindStringSubmatch(l); m != nil {
				v, _ := strconv.ParseInt(m[3], 10, 64)
				if m[1] == "in" {
					child.In, child.SPIIn = v, m[2]
				} else {
					child.Out = v
				}
			} else if m := childInst.FindStringSubmatch(l); m != nil {
				child.AgeSec, _ = strconv.ParseInt(m[1], 10, 64)
			}
		}
	}
	if cur != nil {
		if child != nil {
			cur.Children = append(cur.Children, *child)
		}
		res = append(res, *cur)
	}
	return res
}

// swanProto maps a vaslid connection name to the accounted protocol (L2TP is
// accounted on the PPP interface instead, to avoid double counting).
func swanProto(conn string) string {
	switch {
	case strings.HasPrefix(conn, "vaslid-ikev2"):
		return contract.ProtoIKEv2
	case conn == "vaslid-xauth":
		return contract.ProtoIPsec
	}
	return ""
}

// swanChildKey identifies a child SA across polls. The child's unique id and
// inbound SPI survive an IKE_SA rekey (children are moved to the new IKE_SA,
// whose id changes): keying by the IKE_SA id counted the whole child again
// after every IKE rekey.
func swanChildKey(c ChildSA) string { return fmt.Sprintf("c%d/%s", c.ID, c.SPIIn) }

type swanFinal struct {
	Proto   string
	UserID  int64
	In, Out int64
}

// swanBaseTTL is how long the baseline of a vanished child SA is kept, so a
// late event or a briefly missing SA (state transition) is never re-counted.
const swanBaseTTL = 5 * time.Minute

// SwanCollector computes usage deltas from SA counters.
//
// Polling alone loses what a child SA transferred between the last poll and
// its deletion (disconnect, rekey, kick): up to a full poll interval of a
// fast download. Monitor subscribes to charon's SA events (VICI), which carry
// every SA with its final counters when it goes down or is rekeyed; Collect
// charges those finals on the next poll.
type SwanCollector struct {
	Runner Runner
	Base   map[string][2]int64
	// Dial overrides the VICI connection (tests).
	Dial func() (net.Conn, error)
	// ListDial overrides the VICI connection of ListSAs (tests).
	ListDial func() (net.Conn, error)
	// OnUp is called (without locks held) when an event shows an established
	// SA with a virtual IP: speed limits are applied to that address at once
	// instead of at the next collection. Found on a real node: a new IKEv2
	// session downloaded 40 MB in 0.5 s at a 5 Mbit/s limit before it was
	// shaped.
	OnUp func()
	// OnEstablished gets every established IKE SA from an event (the agent
	// terminates SAs of held users at once); OnConnect runs whenever the
	// event connection to charon is (re)established, e.g. after a charon
	// restart reloaded its credentials from disk.
	OnEstablished func([]IKESA)
	OnConnect     func()

	mu     sync.Mutex
	finals map[string]swanFinal
	seenAt map[string]time.Time
}

// Observe records the counters of SAs seen by the event monitor.
func (s *SwanCollector) Observe(sas []IKESA) {
	up := false
	for _, sa := range sas {
		if sa.State == "ESTABLISHED" && sa.VirtualIP != "" && swanProto(sa.Conn) != "" {
			up = true
		}
	}
	if up && s.OnUp != nil {
		s.OnUp()
	}
	if s.OnEstablished != nil {
		var est []IKESA
		for _, sa := range sas {
			if sa.State == "ESTABLISHED" && swanProto(sa.Conn) != "" {
				est = append(est, sa)
			}
		}
		if len(est) > 0 {
			s.OnEstablished(est)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finals == nil {
		s.finals = map[string]swanFinal{}
	}
	for _, sa := range sas {
		proto := swanProto(sa.Conn)
		uid, ok := contract.ParseUserEmail(sa.Identity)
		if proto == "" || !ok {
			continue
		}
		for _, c := range sa.Children {
			if c.SPIIn == "" {
				continue
			}
			k := swanChildKey(c)
			f := s.finals[k]
			s.finals[k] = swanFinal{Proto: proto, UserID: uid, In: max(f.In, c.In), Out: max(f.Out, c.Out)}
		}
	}
}

// Monitor feeds SA events from charon's VICI socket to Observe until ctx
// ends, reconnecting when charon restarts.
func (s *SwanCollector) Monitor(ctx context.Context, enabled func() bool) {
	dial := s.Dial
	if dial == nil {
		dial = func() (net.Conn, error) { return net.DialTimeout("unix", ViciSocket, 5*time.Second) }
	}
	for ctx.Err() == nil {
		if enabled() {
			if conn, err := dial(); err == nil {
				if s.OnConnect != nil {
					go s.OnConnect()
				}
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				viciWatch(conn, s.Observe)
				stop()
				conn.Close()
			}
		}
		// short: after a charon restart the held users' secrets are unloaded
		// again as soon as the connection is back
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

// Collect returns per-user deltas and sessions for IKEv2 and XAuth.
func (s *SwanCollector) Collect(ctx context.Context, now time.Time) (map[string]map[int64][2]int64, []contract.Session, []IKESA, error) {
	sas, err := s.ListSAs(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	s.mu.Lock()
	finals := s.finals
	s.finals = map[string]swanFinal{}
	if s.seenAt == nil {
		s.seenAt = map[string]time.Time{}
	}
	s.mu.Unlock()
	deltas := map[string]map[int64][2]int64{contract.ProtoIKEv2: {}, contract.ProtoIPsec: {}}
	account := func(proto string, uid int64, key, legacy string, in, out int64) {
		prev, had := s.Base[key]
		if !had && legacy != "" {
			// baseline written by agents before the child-id key
			prev, had = s.Base[legacy]
			delete(s.Base, legacy)
		}
		s.seenAt[key] = now
		if in < prev[0] || out < prev[1] {
			s.Base[key] = [2]int64{in, out} // cannot happen for one SPI; never charge negative
			return
		}
		s.Base[key] = [2]int64{in, out}
		if up, down := in-prev[0], out-prev[1]; up > 0 || down > 0 {
			d := deltas[proto][uid]
			deltas[proto][uid] = [2]int64{d[0] + up, d[1] + down}
		}
	}
	var sessions []contract.Session
	for _, sa := range sas {
		proto := swanProto(sa.Conn)
		uid, ok := contract.ParseUserEmail(sa.Identity)
		if proto == "" || !ok {
			continue
		}
		if sa.State == "ESTABLISHED" {
			sessions = append(sessions, contract.Session{UserID: uid, Protocol: proto, DeviceKey: fmt.Sprintf("ike:%d", sa.ID), RemoteIP: sa.RemoteIP, StartedAt: now.Unix() - sa.Age})
		}
		// Counters are charged in every state (REKEYING, DELETING...): a child
		// skipped for one poll lost its baseline and was counted twice.
		for _, c := range sa.Children {
			if c.SPIIn == "" {
				continue
			}
			k := swanChildKey(c)
			in, out := c.In, c.Out
			if f, ok := finals[k]; ok {
				in, out = max(in, f.In), max(out, f.Out)
				delete(finals, k)
			}
			account(proto, uid, k, fmt.Sprintf("%d/%d/%s", sa.ID, c.ID, c.SPIIn), in, out)
		}
	}
	// Children that went down since the last poll: charge their final counters.
	keys := make([]string, 0, len(finals))
	for k := range finals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		f := finals[k]
		account(f.Proto, f.UserID, k, "", f.In, f.Out)
	}
	for k := range s.Base {
		at, ok := s.seenAt[k]
		if !ok {
			s.seenAt[k] = now // restored from the journal: start its TTL now
			continue
		}
		if now.Sub(at) > swanBaseTTL {
			delete(s.Base, k)
			delete(s.seenAt, k)
		}
	}
	return deltas, sessions, sas, nil
}
