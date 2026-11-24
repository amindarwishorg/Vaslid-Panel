package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// In-process query of xray's StatsService (gRPC over unencrypted HTTP/2 on
// the loopback API port), without spawning `xray api statsquery` (~20 ms CPU
// per call). Used by the lease watch, which reads the uncollected counters
// every 100 ms: the quota overshoot is the user's rate times the time between
// two reads plus the cut, so cheaper reads mean a smaller overshoot. No
// third-party gRPC/protobuf code: the two messages are encoded by hand.
//
//	QueryStatsRequest  { string pattern = 1; bool reset = 2; }
//	QueryStatsResponse { repeated Stat stat = 1; }
//	Stat               { string name = 1; int64 value = 2; }

const xrayStatsMethod = "/xray.app.stats.command.StatsService/QueryStats"

var xrayH2C = func() *http.Client {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	return &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Protocols: p, Proxy: nil, MaxIdleConns: 2}}
}()

func pbAppendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func pbVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7f) << (7 * i)
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	return 0, 0
}

// pbFields walks a protobuf message and calls fn for each field (wire types
// varint and length-delimited; others are skipped).
func pbFields(b []byte, fn func(num int, varint uint64, data []byte)) error {
	for len(b) > 0 {
		key, n := pbVarint(b)
		if n == 0 {
			return errors.New("protobuf: bad key")
		}
		b = b[n:]
		num, wt := int(key>>3), key&7
		switch wt {
		case 0:
			v, n := pbVarint(b)
			if n == 0 {
				return errors.New("protobuf: bad varint")
			}
			fn(num, v, nil)
			b = b[n:]
		case 2:
			l, n := pbVarint(b)
			if n == 0 || uint64(len(b)-n) < l {
				return errors.New("protobuf: bad length")
			}
			fn(num, 0, b[n:n+int(l)])
			b = b[n+int(l):]
		case 1:
			if len(b) < 8 {
				return errors.New("protobuf: short fixed64")
			}
			b = b[8:]
		case 5:
			if len(b) < 4 {
				return errors.New("protobuf: short fixed32")
			}
			b = b[4:]
		default:
			return fmt.Errorf("protobuf: wire type %d", wt)
		}
	}
	return nil
}

// xrayGRPC calls a unary method of xray's API and returns the response
// messages (protobuf bytes).
func xrayGRPC(ctx context.Context, port int, method string, msg []byte) ([][]byte, error) {
	frame := make([]byte, 5, 5+len(msg))
	binary.BigEndian.PutUint32(frame[1:], uint32(len(msg)))
	frame = append(frame, msg...)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:"+strconv.Itoa(port)+method, bytes.NewReader(frame))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	resp, err := xrayH2C.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	for _, h := range []http.Header{resp.Trailer, resp.Header} {
		if st := h.Get("Grpc-Status"); st != "" && st != "0" {
			return nil, fmt.Errorf("xray api: grpc-status %s %s", st, h.Get("Grpc-Message"))
		}
	}
	var out [][]byte
	for len(body) >= 5 {
		l := int(binary.BigEndian.Uint32(body[1:5]))
		if body[0] != 0 || len(body) < 5+l {
			return nil, errors.New("xray api: bad grpc frame")
		}
		out = append(out, body[5:5+l])
		body = body[5+l:]
	}
	return out, nil
}

func pbString(num int, v string) []byte {
	b := pbAppendVarint(nil, uint64(num<<3|2))
	b = pbAppendVarint(b, uint64(len(v)))
	return append(b, v...)
}

// xrayQueryStats returns name -> value of the counters matching pattern.
func xrayQueryStats(ctx context.Context, port int, pattern string, reset bool) (map[string]int64, error) {
	msg := pbString(1, pattern)
	if reset {
		msg = append(msg, 0x10, 1)
	}
	msgs, err := xrayGRPC(ctx, port, xrayStatsMethod, msg)
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, m := range msgs {
		err := pbFields(m, func(num int, _ uint64, data []byte) {
			if num != 1 {
				return
			}
			var name string
			var value int64
			pbFields(data, func(n int, v uint64, d []byte) {
				switch n {
				case 1:
					name = string(d)
				case 2:
					value = int64(v)
				}
			})
			if name != "" {
				out[name] = value
			}
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// xrayOnlineUsers returns the emails of users with live connections
// (GetAllOnlineUsers: "user>>>u7.vless>>>online" -> "u7.vless"). A variable
// for tests.
var xrayOnlineUsers = xrayOnlineUsersGRPC

func xrayOnlineUsersGRPC(ctx context.Context, port int) ([]string, error) {
	msgs, err := xrayGRPC(ctx, port, "/xray.app.stats.command.StatsService/GetAllOnlineUsers", nil)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range msgs {
		pbFields(m, func(num int, _ uint64, d []byte) {
			if num == 1 {
				name := string(d)
				if p := strings.Split(name, ">>>"); len(p) >= 2 {
					name = p[1]
				}
				out = append(out, name)
			}
		})
	}
	return out, nil
}

// xrayOnlineIPs returns ip -> last seen (unix) of a user's live connections
// (GetStatsOnlineIpList). A variable for tests.
var xrayOnlineIPs = xrayOnlineIPsGRPC

func xrayOnlineIPsGRPC(ctx context.Context, port int, email string) (map[string]int64, error) {
	msgs, err := xrayGRPC(ctx, port, "/xray.app.stats.command.StatsService/GetStatsOnlineIpList", pbString(1, "user>>>"+email+">>>online"))
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, m := range msgs {
		pbFields(m, func(num int, _ uint64, d []byte) {
			if num != 2 { // map<string,int64> ips = 2: entries {key = 1, value = 2}
				return
			}
			var ip string
			var at int64
			pbFields(d, func(n int, v uint64, kd []byte) {
				switch n {
				case 1:
					ip = string(kd)
				case 2:
					at = int64(v)
				}
			})
			if ip != "" {
				out[ip] = at
			}
		})
	}
	return out, nil
}

// statsJSON renders counters in the CLI's JSON form for ParseXrayStats.
func statsJSON(m map[string]int64) []byte {
	type stat struct {
		Name  string `json:"name"`
		Value int64  `json:"value"`
	}
	var doc struct {
		Stat []stat `json:"stat"`
	}
	for k, v := range m {
		doc.Stat = append(doc.Stat, stat{k, v})
	}
	b, _ := json.Marshal(doc)
	return b
}

// xrayQueryPatterns is xrayQueryStats for several substrings at once
// (QueryStatsRequest.patterns = 3): the lease watch reads only the counters
// of users close to their ceiling every 100 ms.
var xrayQueryPatterns = xrayQueryPatternsGRPC // a variable for tests

func xrayQueryPatternsGRPC(ctx context.Context, port int, patterns []string) (map[string]int64, error) {
	var msg []byte
	for _, p := range patterns {
		msg = append(msg, pbString(3, p)...)
	}
	msgs, err := xrayGRPC(ctx, port, xrayStatsMethod, msg)
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, m := range msgs {
		pbFields(m, func(num int, _ uint64, data []byte) {
			if num != 1 {
				return
			}
			var name string
			var value int64
			pbFields(data, func(n int, v uint64, d []byte) {
				switch n {
				case 1:
					name = string(d)
				case 2:
					value = int64(v)
				}
			})
			if name != "" {
				out[name] = value
			}
		})
	}
	return out, nil
}

// xrayRemoveUser removes one client from an inbound through
// HandlerService.AlterInbound(RemoveUserOperation) — ~1 ms, no process.
//
//	AlterInboundRequest { string tag = 1; TypedMessage operation = 2; }
//	TypedMessage        { string type = 1; bytes value = 2; }
//	RemoveUserOperation { string email = 1; }
func xrayRemoveUser(ctx context.Context, port int, tag, email string) error {
	op := pbString(1, email)
	tm := pbString(1, "xray.app.proxyman.command.RemoveUserOperation")
	tm = append(tm, pbAppendVarint(nil, 2<<3|2)...)
	tm = pbAppendVarint(tm, uint64(len(op)))
	tm = append(tm, op...)
	msg := pbString(1, tag)
	msg = append(msg, pbAppendVarint(nil, 2<<3|2)...)
	msg = pbAppendVarint(msg, uint64(len(tm)))
	msg = append(msg, tm...)
	_, err := xrayGRPC(ctx, port, "/xray.app.proxyman.command.HandlerService/AlterInbound", msg)
	return err
}

// xrayLiveIPs returns the source IPs of the given users' live xray
// connections, straight from xray (not from the last collection).
//
// Real test (dev.102): a user that had connected 2 s before its lease ran out
// was not in the last collection's sessions yet, so the cut removed it from
// the inbound but closed none of its open connections, which kept running at
// line rate until the panel's kick ~2.5 s later (+760 MiB on 500 MiB).
func (a *Agent) xrayLiveIPs(ctx context.Context, st *contract.NodeState, uids []int64) []string {
	if a.Cfg.DryRun || st == nil || st.Xray == nil || len(uids) == 0 {
		return nil
	}
	want := map[int64]bool{}
	for _, uid := range uids {
		want[uid] = true
	}
	// one call for who is online at all; IPs only for those (a bulk removal
	// of thousands of users costs one call, not one per user and inbound)
	var online map[string]bool
	if emails, err := xrayOnlineUsers(ctx, XrayAPIPort); err == nil {
		online = map[string]bool{}
		for _, e := range emails {
			online[e] = true
		}
	}
	seen := map[string]bool{}
	var out []string
	asked := map[string]bool{}
	for _, ib := range st.Xray.Inbounds {
		for _, u := range ib.Users {
			email := contract.XrayEmail(u.UserID, ib.Protocol)
			if !want[u.UserID] || asked[email] || (online != nil && !online[email]) {
				continue
			}
			asked[email] = true
			ips, err := xrayOnlineIPs(ctx, XrayAPIPort, email)
			if err != nil {
				continue
			}
			for ip := range ips {
				if ip = NormalizeIP(ip); ip != "" && !seen[ip] {
					seen[ip] = true
					out = append(out, ip)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}
