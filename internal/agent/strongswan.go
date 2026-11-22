package agent

import (
	"bufio"
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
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
        local_ts = dynamic[udp/l2tp]
        remote_ts = dynamic[udp/%any]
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
			fmt.Fprintf(&b, "  eap-%d {\n    id = %s\n    secret = %s\n  }\n", n, swanStr(u.Name), swanStr(u.Password))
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
			fmt.Fprintf(&b, "  xauth-%d {\n    id = %s\n    secret = %s\n  }\n", n, swanStr(u.Name), swanStr(u.Password))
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

func sortedUsers(us []contract.PassUser) []contract.PassUser {
	out := append([]contract.PassUser(nil), us...)
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out
}

// ---- runtime SA parsing ----

var (
	saHeadRe   = regexp.MustCompile(`^(\S+): #(\d+), (\w+), IKEv(\d)`)
	saRemoteRe = regexp.MustCompile(`^\s+remote\s+'[^']*'\s+@\s+([^\[\s]+)\[\d+\](?:\s+(EAP|XAuth):\s+'([^']+)')?(?:\s+\[([0-9a-fA-F.:]+)\])?`)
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
	Identity  string // EAP / XAuth identity
	VirtualIP string
	Children  []ChildSA
	Age       int64
}

// ChildSA carries byte counters of one child SA.
type ChildSA struct {
	ID     int
	SPIIn  string
	In     int64
	Out    int64
	AgeSec int64
}

// ParseListSAs parses `swanctl --list-sas` output.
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
		if m := saRemoteRe.FindStringSubmatch(l); m != nil && child == nil {
			cur.RemoteIP, cur.Identity, cur.VirtualIP = m[1], m[3], m[4]
			continue
		}
		if m := childHead.FindStringSubmatch(l); m != nil {
			if child != nil {
				cur.Children = append(cur.Children, *child)
			}
			id, _ := strconv.Atoi(m[2])
			child = &ChildSA{ID: id}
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

// SwanCollector computes usage deltas from SA counters.
type SwanCollector struct {
	Runner Runner
	Base   map[string][2]int64
}

// Collect returns per-user deltas and sessions for IKEv2 and XAuth (L2TP is
// accounted on the PPP interface instead, to avoid double counting).
func (s *SwanCollector) Collect(ctx context.Context, now time.Time) (map[string]map[int64][2]int64, []contract.Session, []IKESA, error) {
	out, err := s.Runner.Run(ctx, "swanctl", "--list-sas")
	if err != nil {
		return nil, nil, nil, err
	}
	sas := ParseListSAs(out)
	deltas := map[string]map[int64][2]int64{contract.ProtoIKEv2: {}, contract.ProtoIPsec: {}}
	var sessions []contract.Session
	seen := map[string]bool{}
	for _, sa := range sas {
		proto := ""
		switch {
		case strings.HasPrefix(sa.Conn, "vaslid-ikev2"):
			proto = contract.ProtoIKEv2
		case sa.Conn == "vaslid-xauth":
			proto = contract.ProtoIPsec
		default:
			continue
		}
		uid, ok := contract.ParseUserEmail(sa.Identity)
		if !ok || sa.State != "ESTABLISHED" {
			continue
		}
		sessions = append(sessions, contract.Session{UserID: uid, Protocol: proto, DeviceKey: fmt.Sprintf("ike:%d", sa.ID), RemoteIP: sa.RemoteIP, StartedAt: now.Unix() - sa.Age})
		for _, c := range sa.Children {
			k := fmt.Sprintf("%d/%d/%s", sa.ID, c.ID, c.SPIIn)
			seen[k] = true
			prev, had := s.Base[k]
			s.Base[k] = [2]int64{c.In, c.Out}
			if !had {
				// New child SA: everything it counted so far is new usage.
				prev = [2]int64{0, 0}
			}
			up, down := c.In-prev[0], c.Out-prev[1]
			if up < 0 || down < 0 {
				continue
			}
			d := deltas[proto][uid]
			deltas[proto][uid] = [2]int64{d[0] + up, d[1] + down}
		}
	}
	for k := range s.Base {
		if !seen[k] {
			delete(s.Base, k)
		}
	}
	return deltas, sessions, sas, nil
}
