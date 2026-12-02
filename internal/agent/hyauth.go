package agent

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Hysteria2 authentication through the agent.
//
// Hysteria's userpass auth hides who connected from where: its API reports
// only per-user byte counters and connection counts. With `auth: type: http`
// hysteria asks the agent for every new connection ({"addr","auth","tx"}),
// so the agent learns the client address of each user. That address is what
// makes per-user speed limits (tc on the client address) and real device
// detection possible, and users can be added or removed without restarting
// hysteria (the config no longer contains them). Found necessary on a real
// node, where a 5 Mbit/s user downloaded at 357 Mbit/s over Hysteria2.

// HyAuthAddr is the loopback listener hysteria posts auth requests to.
const HyAuthAddr = "127.0.0.1:10086"

// HyAuthURL is the auth endpoint of one hysteria core.
func HyAuthURL(coreID int64) string {
	return "http://" + HyAuthAddr + "/hysteria/auth/" + strconv.FormatInt(coreID, 10)
}

type hyAuthReq struct {
	Addr string `json:"addr"`
	Auth string `json:"auth"`
}

type hyAuthResp struct {
	OK bool   `json:"ok"`
	ID string `json:"id"`
}

// hyClient is one authenticated hysteria connection source.
type hyClient struct {
	Addr string // ip:port as seen by hysteria
	At   time.Time
}

// splitHyAuth parses the client auth string: "u7:password" (URL userinfo
// form) or a bare secret (name = secret, password empty).
func splitHyAuth(s string) (string, string) {
	if u, err := url.PathUnescape(s); err == nil {
		s = u
	}
	name, pw, _ := strings.Cut(s, ":")
	return name, pw
}

// hyAuthenticate decides a hysteria login and records the client address.
// The auth string is either the user's secret alone (links since
// 0.1.0-alpha.4) or "u7:secret" (older links). Secrets are random per user,
// so the secret identifies the user within the core.
func (a *Agent) hyAuthenticate(coreID int64, req hyAuthReq) hyAuthResp {
	name, pw := splitHyAuth(req.Auth)
	want := int64(0)
	if pw == "" {
		pw = name // secret only
	} else if uid, ok := contract.ParseUserEmail(name); ok {
		want = uid
	} else {
		return hyAuthResp{}
	}
	if pw == "" {
		return hyAuthResp{}
	}
	ip := hostOf(req.Addr)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state == nil {
		return hyAuthResp{}
	}
	for _, h := range a.state.Hysteria2 {
		if h.CoreID != coreID {
			continue
		}
		for _, u := range h.Users {
			if subtle.ConstantTimeCompare([]byte(u.Password), []byte(pw)) != 1 || (want != 0 && u.UserID != want) {
				continue
			}
			uid := u.UserID
			if a.held[uid] { // byte lease exhausted on this node
				return hyAuthResp{}
			}
			if k, ok := a.kickedUsers[uid]; ok && time.Now().Before(k.until) {
				return hyAuthResp{}
			}
			if k, ok := a.kickedHy[strconv.FormatInt(uid, 10)+"|"+ip]; ok && time.Now().Before(k.until) {
				return hyAuthResp{}
			}
			if !a.deviceAdmitLocked(uid, contract.DeviceIdentity(contract.ProtoHysteria2, "hy2ip:"+ip, ip)) {
				return hyAuthResp{} // device limit: refused before any traffic
			}
			if a.hyClients[uid] == nil {
				a.hyClients[uid] = map[string]hyClient{}
			}
			a.hyClients[uid][req.Addr] = hyClient{Addr: req.Addr, At: time.Now()}
			return hyAuthResp{OK: true, ID: contract.UserEmail(uid)}
		}
	}
	return hyAuthResp{}
}

func hostOf(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return NormalizeIP(addr)
	}
	return h
}

// hyAuthHandler serves POST /hysteria/auth/{core}.
func (a *Agent) hyAuthHandler() http.Handler {
	mux := http.NewServeMux()
	// A new PPP (L2TP/PPTP) session: apply its speed limit before the hook
	// returns. Found on a real node: sessions ran unshaped until the next
	// collection. The call only triggers an idempotent reshape.
	mux.HandleFunc("POST /ppp/up", func(w http.ResponseWriter, r *http.Request) {
		// decide from memory first (fast, no lock held by an apply), then
		// shape in the background
		q := r.URL.Query()
		// only a real PPP interface name (the hooks pass pppd's), so local
		// callers cannot fill the device memory with made-up sessions
		ok := pppIfaceRe.MatchString(q.Get("iface")) && a.pppAdmit(q.Get("user"))
		if ok {
			if uid, isUser := contract.ParseUserEmail(q.Get("user")); isUser {
				proto := contract.ProtoL2TP
				if q.Get("proto") == "vaslid-pptp" {
					proto = contract.ProtoPPTP
				}
				ok = a.deviceAdmit(uid, contract.DeviceIdentity(proto, "ppp:"+q.Get("iface"), ""))
			}
		}
		pre := q.Get("stage") == "pre" // before the interface is up: nothing to shape yet
		if ok && pre {
			// IP pool: refuse a session on another owner's dedicated address,
			// map the session's address before the interface carries traffic
			if uid, isUser := contract.ParseUserEmail(q.Get("user")); isUser {
				if l2tpParamSlot(q.Get("proto")) > 0 {
					// a dedicated L2TP instance: it listens only on its
					// address, so that is the address dialed; an unknown
					// slot (stale instance) is refused
					dialed, known := a.l2tpSlotAddr(q.Get("proto"))
					ok = known && a.pppPoolAdmitDedicated(r.Context(), uid, q.Get("ip"), dialed)
				} else {
					dialed := a.pppDialedAddr(r.Context(), q.Get("proto"), q.Get("outer"), q.Get("pid"))
					ok = a.pppPoolAdmit(r.Context(), uid, q.Get("ip"), dialed)
				}
			}
		}
		if !pre {
			a.triggerReshape()
		}
		if !ok {
			a.Log.Info("ppp session refused", "user", r.URL.Query().Get("user"), "iface", r.URL.Query().Get("iface"), "before_interface_up", pre)
			w.Write([]byte("deny"))
			return
		}
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("POST /hysteria/auth/{core}", func(w http.ResponseWriter, r *http.Request) {
		core, err := strconv.ParseInt(r.PathValue("core"), 10, 64)
		if err != nil {
			http.Error(w, "bad core", http.StatusBadRequest)
			return
		}
		var req hyAuthReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(a.hyAuthenticate(core, req))
	})
	return mux
}

// ServeHysteriaAuth runs the loopback auth listener until ctx ends.
func (a *Agent) ServeHysteriaAuth(ctx context.Context) error {
	srv := &http.Server{Addr: HyAuthAddr, Handler: a.hyAuthHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// hySessions turns hysteria's per-user connection counts into sessions with
// real client addresses (the newest `count` authenticated addresses of the
// user). Users that went offline are forgotten.
func (a *Agent) hySessions(online map[int64]int) []contract.Session {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []contract.Session
	for uid, cl := range a.hyClients {
		n := online[uid]
		if n <= 0 {
			delete(a.hyClients, uid)
			continue
		}
		list := make([]hyClient, 0, len(cl))
		for _, c := range cl {
			list = append(list, c)
		}
		sort.Slice(list, func(i, j int) bool { return list[i].At.After(list[j].At) })
		if len(list) > n {
			for _, c := range list[n:] {
				delete(cl, c.Addr) // closed earlier
			}
			list = list[:n]
		}
		seen := map[string]bool{}
		for _, c := range list {
			ip := hostOf(c.Addr)
			if seen[ip] {
				continue
			}
			seen[ip] = true
			out = append(out, contract.Session{UserID: uid, Protocol: contract.ProtoHysteria2, DeviceKey: "hy2ip:" + ip, RemoteIP: ip, StartedAt: c.At.Unix()})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UserID != out[j].UserID {
			return out[i].UserID < out[j].UserID
		}
		return out[i].RemoteIP < out[j].RemoteIP
	})
	return out
}

// hyShape returns the hysteria client addresses of speed-limited users.
func (a *Agent) hyShape(limits map[int64]int) map[int64]HyShaped {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[int64]HyShaped{}
	for uid, cl := range a.hyClients {
		m := limits[uid]
		if m <= 0 || len(cl) == 0 {
			continue
		}
		addrs := make([]string, 0, len(cl))
		for addr := range cl {
			addrs = append(addrs, addr)
		}
		sort.Strings(addrs)
		out[uid] = HyShaped{Mbps: m, Addrs: addrs}
	}
	return out
}

// pppAdmit decides whether a new L2TP/PPTP session of peer name user (u7)
// may stay up: the user must be in the current L2TP or PPTP state, not held
// by its byte lease and not blocked by a kick.
func (a *Agent) pppAdmit(user string) bool {
	uid, ok := contract.ParseUserEmail(user)
	if !ok {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.held[uid] {
		return false
	}
	if k, blocked := a.kickedUsers[uid]; blocked && time.Now().Before(k.until) {
		return false
	}
	st := a.state
	if st == nil {
		return false
	}
	known := false
	if l := l2tpOf(st); l != nil {
		for _, u := range l.Users {
			known = known || u.UserID == uid
		}
	}
	if st.PPTP != nil {
		for _, u := range st.PPTP.Users {
			known = known || u.UserID == uid
		}
	}
	return known
}

// triggerReshape asks the agent loop for an immediate reshape (non-blocking).
func (a *Agent) triggerReshape() {
	select {
	case a.reshapeCh <- struct{}{}:
	default:
	}
}

var pppIfaceRe = regexp.MustCompile(`^ppp[0-9]{1,5}$`)
