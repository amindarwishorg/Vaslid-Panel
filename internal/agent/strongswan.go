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

// Connection names (v1.2.0): one strongSwan connection per core,
// "vaslid-<kind>-<core id>" (IKEv2 cores with an additional PSK
// connection: "vaslid-ikev2psk-<core id>"). Every name starts with the
// pre-v1.2.0 prefix, so accounting (swanProto) is unchanged.
func swanConnName(kind string, coreID int64) string {
	return "vaslid-" + kind + "-" + strconv.FormatInt(coreID, 10)
}

// SwanConnCore returns the core id of a vaslid connection name (0 for the
// pre-v1.2.0 names without an id).
func SwanConnCore(conn string) int64 {
	i := strings.LastIndexByte(conn, '-')
	if i < 0 || !strings.HasPrefix(conn, "vaslid-") {
		return 0
	}
	v, err := strconv.ParseInt(conn[i+1:], 10, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

// IKEv2CertFile is the swanctl file name of a core's server certificate
// (in x509/) and key (in private/).
func IKEv2CertFile(coreID int64) string {
	return "vaslid-ikev2-" + strconv.FormatInt(coreID, 10) + ".pem"
}

// swanLocalAddrs: the addresses a core's connection answers on. A core
// bound to an address answers only there. A node-wide core (Local "")
// answers on the node's main address when the node also has cores bound to
// addresses (mainOnly), otherwise on every address (pre-v1.2.0 behaviour:
// owners of dedicated IPs dial the shared connection on their own IP).
func swanLocalAddrs(local, mainOnly string) string {
	if local != "" {
		return "    local_addrs = " + local + "\n"
	}
	if mainOnly != "" {
		return "    local_addrs = " + mainOnly + "\n"
	}
	return ""
}

// swanIfID: the children line binding a core's inbound SAs and policies to
// the XFRM interface of the strict IPsec-engine tunnel that carries its
// address ("" when none).
func swanIfID(s *contract.StrongSwanSpec, local string) string {
	if id, ok := s.TunnelIfIDs[local]; ok && local != "" && id > 0 {
		return fmt.Sprintf("        if_id_in = %d\n", id)
	}
	return ""
}

// RenderSwanctl renders /etc/swanctl/conf.d/vaslid.conf for every IPsec
// based core (s normalized: lists only).
//
// IKEv1 (XAuth, L2TP) pre-shared keys are selected by charon in main mode
// before any identity is known, from the local address: each IKEv1
// connection bound to an address gets the local identity = that address
// and its PSK is stored under that identity. Two IKEv1 cores on the same
// address therefore need the same PSK (the panel enforces it); cores on
// different addresses have independent PSKs.
//
// Every client CHILD_SA has replay_window = 1024 (strongSwan default 32):
// many concurrent flows through a relay tunnel reorder ESP packets by more
// than 32, which the default window drops as replays (V-31).
func RenderSwanctl(s *contract.StrongSwanSpec, blocked map[int64]bool, mainOnly string) string {
	var b strings.Builder
	b.WriteString("# Managed by vaslid-agent. Do not edit.\nconnections {\n")
	pools := []string{}
	bound := false
	for _, k := range s.IKEv2Cores {
		bound = bound || k.Local != ""
	}
	for _, x := range s.XAuthCores {
		bound = bound || x.Local != ""
	}
	for _, l := range s.L2TPCores {
		bound = bound || l.Local != ""
	}
	if !bound {
		mainOnly = ""
	}
	ikev2 := sortedIKEv2(s.IKEv2Cores)
	for _, k := range ikev2 {
		local := "    local {\n      auth = pubkey\n      certs = " + IKEv2CertFile(k.CoreID) + "\n      id = " + swanStr(k.ServerID) + "\n    }\n"
		if k.Mode == "psk" {
			local = "    local {\n      auth = psk\n      id = " + swanStr(k.ServerID) + "\n    }\n"
		}
		name := swanConnName("ikev2", k.CoreID)
		fmt.Fprintf(&b, `  %s {
    version = 2
%s    proposals = aes256gcm16-prfsha384-ecp384,aes256gcm16-prfsha256-ecp256,aes256-sha256-modp2048,aes128-sha256-modp2048,aes256-sha1-modp2048,default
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
      %s {
        local_ts = 0.0.0.0/0
        esp_proposals = aes256gcm16,aes128gcm16,aes256-sha256,aes128-sha256,aes256-sha1,default
        replay_window = 1024
        dpd_action = clear
        rekey_time = 0s
%s      }
    }
  }
`, name, swanLocalAddrs(k.Local, mainOnly), local, name, swanIfID(s, k.Local))
		if k.Mode == "cert" && k.PSK != "" {
			// Optional second connection for clients that only support PSK + EAP.
			pname := swanConnName("ikev2psk", k.CoreID)
			fmt.Fprintf(&b, `  %s {
    version = 2
%s    proposals = aes256gcm16-prfsha256-ecp256,aes256-sha256-modp2048,aes128-sha256-modp2048,default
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
      %s {
        local_ts = 0.0.0.0/0
        esp_proposals = aes256gcm16,aes256-sha256,aes128-sha256,default
        replay_window = 1024
        dpd_action = clear
%s      }
    }
  }
`, pname, swanLocalAddrs(k.Local, mainOnly), swanStr("psk."+k.ServerID), pname, swanIfID(s, k.Local))
		}
	}
	if len(ikev2) > 0 {
		k := ikev2[0]
		pools = append(pools, fmt.Sprintf("  vaslid-ikev2-pool {\n    addrs = %s\n    dns = %s\n  }\n", k.Pool, strings.Join(k.DNS, ",")))
	}
	v1local := func(local string) string {
		if local == "" {
			return "    local {\n      auth = psk\n    }\n"
		}
		return "    local {\n      auth = psk\n      id = " + local + "\n    }\n"
	}
	xauth := sortedXAuth(s.XAuthCores)
	for _, x := range xauth {
		name := swanConnName("xauth", x.CoreID)
		fmt.Fprintf(&b, `  %s {
    version = 1
%s    proposals = aes256-sha256-modp2048,aes256-sha1-modp2048,aes128-sha1-modp2048,aes256-sha1-modp1024,aes128-sha1-modp1024,3des-sha1-modp1024,default
    pools = vaslid-xauth-pool
    unique = never
    encap = yes
    dpd_delay = 30s
%s    remote {
      auth = psk
    }
    remote-xauth {
      auth = xauth
    }
    children {
      %s {
        local_ts = 0.0.0.0/0
        esp_proposals = aes256-sha256,aes256-sha1,aes128-sha1,3des-sha1,default
        replay_window = 1024
        dpd_action = clear
%s      }
    }
  }
`, name, swanLocalAddrs(x.Local, mainOnly), v1local(x.Local), name, swanIfID(s, x.Local))
	}
	if len(xauth) > 0 {
		x := xauth[0]
		pools = append(pools, fmt.Sprintf("  vaslid-xauth-pool {\n    addrs = %s\n    dns = %s\n  }\n", x.Pool, strings.Join(x.DNS, ",")))
	}
	l2tp := sortedL2TP(s.L2TPCores)
	for _, l := range l2tp {
		name := swanConnName("l2tp", l.CoreID)
		fmt.Fprintf(&b, `  %s {
    version = 1
%s    proposals = aes256-sha1-modp2048,aes128-sha1-modp2048,aes256-sha1-modp1024,aes128-sha1-modp1024,3des-sha1-modp1024,default
    unique = never
    encap = yes
%s    remote {
      auth = psk
    }
    children {
      %s {
        mode = transport
        local_ts = dynamic[udp/1701]
        remote_ts = dynamic[udp]
        esp_proposals = aes256-sha1,aes128-sha1,3des-sha1,default
        replay_window = 1024
        dpd_action = clear
%s      }
    }
  }
`, name, swanLocalAddrs(l.Local, mainOnly), v1local(l.Local), name, swanIfID(s, l.Local))
	}
	b.WriteString("}\n\npools {\n")
	for _, p := range pools {
		b.WriteString(p)
	}
	// IKEv1 PSKs: per address (first core wins; the panel keeps them equal);
	// node-wide cores answer only on the main address when other cores are
	// bound (mainOnly), so their key is that address's; otherwise (no bound
	// core) one key without an identity.
	//
	// charon's IKEv1 main-mode responder looks the key up by (local address,
	// client address) and ranks candidates by the CLIENT side match first:
	// a key owned by the local address alone does not match the client
	// (NONE) and lost against a key for %any (ANY). Real finding (v1.2.0):
	// ip3 with its own PSK was refused and accepted the main IP's key. So
	// every per-address key also lists %any: same client match (ANY), the
	// local address decides (PERFECT > ANY). IKEv2 PSKs get %any too when
	// per-address keys exist, so an IKEv2 lookup (by the server identity)
	// still prefers its own key.
	byAddr := map[string]string{}
	anyPSK := map[string]bool{}
	add := func(local, psk string) {
		if local == "" {
			local = mainOnly
		}
		if local == "" {
			anyPSK[psk] = true
		} else if _, ok := byAddr[local]; !ok {
			byAddr[local] = psk
		}
	}
	for _, x := range xauth {
		add(x.Local, x.PSK)
	}
	for _, l := range l2tp {
		add(l.Local, l.PSK)
	}
	addrs := make([]string, 0, len(byAddr))
	for a := range byAddr {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)
	anyID := ""
	if len(addrs) > 0 {
		anyID = "    id-any = %any\n"
	}
	b.WriteString("}\n\nsecrets {\n")
	for _, k := range ikev2 {
		id := strconv.FormatInt(k.CoreID, 10)
		if k.Mode == "psk" {
			fmt.Fprintf(&b, "  ike-ikev2-%s {\n    id = %s\n%s    secret = %s\n  }\n", id, swanStr(k.ServerID), anyID, swanStr(k.PSK))
		} else if k.PSK != "" {
			fmt.Fprintf(&b, "  ike-ikev2psk-%s {\n    id = %s\n%s    secret = %s\n  }\n", id, swanStr("psk."+k.ServerID), anyID, swanStr(k.PSK))
		}
		if k.Mode == "cert" {
			fmt.Fprintf(&b, "  private-ikev2-%s {\n    file = %s\n  }\n", id, IKEv2CertFile(k.CoreID))
		}
	}
	for _, sec := range sortedSecrets(swanUserSecretsOf(s, blocked)) {
		// The section name is the secret's unique id in charon: per user,
		// so a held user's secret can be unloaded from memory (VICI
		// unload-shared) even when this file cannot be rewritten.
		fmt.Fprintf(&b, "  %s {\n    id = %s\n    secret = %s\n  }\n", sec.id, swanStr(sec.Owner), swanStr(sec.Secret))
	}
	for i, a := range addrs {
		fmt.Fprintf(&b, "  ike-v1addr-%d {\n    id-addr = %s\n    id-any = %%any\n    secret = %s\n  }\n", i, a, swanStr(byAddr[a]))
	}
	keys := make([]string, 0, len(anyPSK))
	for k := range anyPSK {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		fmt.Fprintf(&b, "  ike-v1psk-%d {\n    secret = %s\n  }\n", i, swanStr(k))
	}
	b.WriteString("}\n")
	return b.String()
}

// IKEv1PSKConflicts lists bound addresses whose IKEv1 cores (XAuth, L2TP)
// carry different PSKs (only the first can work; the panel prevents it).
func IKEv1PSKConflicts(s *contract.StrongSwanSpec) []string {
	psk := map[string]string{}
	bad := map[string]bool{}
	check := func(local, p string) {
		if local == "" {
			return
		}
		if q, ok := psk[local]; ok && q != p {
			bad[local] = true
		}
		psk[local] = p
	}
	for _, x := range sortedXAuth(s.XAuthCores) {
		check(x.Local, x.PSK)
	}
	for _, l := range sortedL2TP(s.L2TPCores) {
		check(l.Local, l.PSK)
	}
	out := make([]string, 0, len(bad))
	for a := range bad {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

func sortedIKEv2(in []contract.IKEv2Spec) []contract.IKEv2Spec {
	out := append([]contract.IKEv2Spec(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i].CoreID < out[j].CoreID })
	return out
}

func sortedXAuth(in []contract.XAuthSpec) []contract.XAuthSpec {
	out := append([]contract.XAuthSpec(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i].CoreID < out[j].CoreID })
	return out
}

func sortedL2TP(in []contract.L2TPSpec) []contract.L2TPSpec {
	out := append([]contract.L2TPSpec(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i].CoreID < out[j].CoreID })
	return out
}

type namedSecret struct {
	id string
	SwanSecret
}

func sortedSecrets(m map[string]SwanSecret) []namedSecret {
	out := make([]namedSecret, 0, len(m))
	for id, s := range m {
		out = append(out, namedSecret{id, s})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

// swanUserSecretsOf are the EAP and XAuth secrets charon must hold: one
// per user (a user's password is the same on every core).
func swanUserSecretsOf(ss *contract.StrongSwanSpec, blocked map[int64]bool) map[string]SwanSecret {
	out := map[string]SwanSecret{}
	if ss == nil {
		return out
	}
	if ss.IKEv2 != nil || ss.XAuth != nil || ss.L2TP != nil {
		ss = ss.Clone()
		ss.Normalize()
	}
	for _, k := range ss.IKEv2Cores {
		for _, u := range k.Users {
			if !blocked[u.UserID] {
				out[SwanSecretIDOf("eap", u)] = SwanSecret{Type: "EAP", Owner: u.Name, Secret: u.Password}
			}
		}
	}
	for _, x := range ss.XAuthCores {
		for _, u := range x.Users {
			if !blocked[u.UserID] {
				out[SwanSecretIDOf("xauth", u)] = SwanSecret{Type: "XAUTH", Owner: u.Name, Secret: u.Password}
			}
		}
	}
	return out
}

// swanCoreUsers: core id -> users allowed on that core's connections
// (s normalized). A session on a core's connection by any other user is
// terminated (the user secrets are shared by every connection).
func swanCoreUsers(s *contract.StrongSwanSpec) map[int64]map[int64]bool {
	out := map[int64]map[int64]bool{}
	add := func(core int64, us []contract.PassUser) {
		m := out[core]
		if m == nil {
			m = map[int64]bool{}
			out[core] = m
		}
		for _, u := range us {
			m[u.UserID] = true
		}
	}
	if s == nil {
		return out
	}
	if s.IKEv2 != nil || s.XAuth != nil || s.L2TP != nil {
		s = s.Clone()
		s.Normalize()
	}
	for _, k := range s.IKEv2Cores {
		add(k.CoreID, k.Users)
	}
	for _, x := range s.XAuthCores {
		add(x.CoreID, x.Users)
	}
	for _, l := range s.L2TPCores {
		add(l.CoreID, l.Users)
	}
	return out
}

// SwanSecretID is the swanctl section name (= charon's unique id) of a
// user's EAP or XAuth secret.
func SwanSecretID(kind string, uid int64) string { return kind + "-u" + strconv.FormatInt(uid, 10) }

// SwanSecretIDOf is SwanSecretID of a credential: an app device's own
// ("eap-u7-d12", W-16) next to the user's, never replacing it.
func SwanSecretIDOf(kind string, u contract.PassUser) string {
	if u.Device > 0 {
		return SwanSecretID(kind, u.UserID) + "-d" + strconv.FormatInt(u.Device, 10)
	}
	return SwanSecretID(kind, u.UserID)
}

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
	case strings.HasPrefix(conn, "vaslid-xauth"):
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
			dk := fmt.Sprintf("ike:%d", sa.ID)
			if _, _, did, _ := contract.ParseCred(sa.Identity); did > 0 {
				dk = contract.DeviceKeyOf(did) // an app device credential (W-16)
			}
			sessions = append(sessions, contract.Session{UserID: uid, Protocol: proto, DeviceKey: dk, RemoteIP: sa.RemoteIP, StartedAt: now.Unix() - sa.Age})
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

// swanDeviceIdentity is the device identity of an IKE SA: an app device
// credential ("u7.d12", W-16) is that device; any other client its address.
func swanDeviceIdentity(sa IKESA) string {
	if _, _, did, ok := contract.ParseCred(sa.Identity); ok && did > 0 {
		return contract.DeviceKeyOf(did)
	}
	return contract.DeviceIdentity(swanProto(sa.Conn), fmt.Sprintf("ike:%d", sa.ID), sa.RemoteIP)
}

// swanDeviceNames: the EAP/XAuth names of app device credentials (W-16) in
// the IKEv2 and XAuth cores of a spec.
func swanDeviceNames(ss *contract.StrongSwanSpec) map[string]bool {
	out := map[string]bool{}
	if ss == nil {
		return out
	}
	for _, c := range ss.IKEv2Cores {
		for _, u := range c.Users {
			if u.Device > 0 {
				out[u.Name] = true
			}
		}
	}
	for _, c := range ss.XAuthCores {
		for _, u := range c.Users {
			if u.Device > 0 {
				out[u.Name] = true
			}
		}
	}
	return out
}
