package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"sort"
	"strconv"
	"time"

	"github.com/xtls/xray-core/core"
)

// Probe results (v1.2.0 app): the old Probe timed one cold request, i.e.
// DNS + TCP + TLS/REALITY + proxy handshake + the server's own DNS, TCP and
// TLS to the test URL + the request — 5 to 7 round trips, which over a
// 150–300 ms path reads as 1–3 s and was shown as "ping" (owner report:
// 3238 ms). The two figures are now measured and shown apart:
//
//   - setup_ms: everything a new connection costs (that first request);
//   - rtt_ms: the median of warm requests on the same proxied connection
//     (keep-alive, reuse checked): one round trip through the server plus
//     the server's short hop to the test URL. This is the latency the
//     traffic sees once connected.
type probeResult struct {
	SetupMs int64   `json:"setup_ms"`
	RttMs   int64   `json:"rtt_ms"`
	Samples []int64 `json:"samples,omitempty"`
	Metric  string  `json:"metric"` // "http" | "ike"
	Error   string  `json:"error,omitempty"`
}

func (r probeResult) json() string {
	b, _ := json.Marshal(r)
	return string(b)
}

func median(v []int64) int64 {
	if len(v) == 0 {
		return -1
	}
	s := append([]int64(nil), v...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2]
}

// ProbeDetail measures an endpoint without touching the running VPN: a
// separate engine instance whose sockets are protected (they leave
// outside the tunnel). samples warm requests follow the first one (1–5).
func ProbeDetail(endpointJSON, url string, timeoutMs, samples int) string {
	r := probeResult{SetupMs: -1, RttMs: -1, Metric: "http"}
	cfg, err := BuildConfig(endpointJSON, `{"tun":false,"no_inbound":true}`)
	if err != nil {
		r.Error = "config"
		return r.json()
	}
	registerProtect()
	cfg = pinWireGuardPeers(cfg)
	c, err := core.LoadConfig("json", bytes.NewReader([]byte(cfg)))
	if err != nil {
		r.Error = "config"
		return r.json()
	}
	in, err := core.New(c)
	if err != nil {
		r.Error = "config"
		return r.json()
	}
	if err := in.Start(); err != nil {
		in.Close()
		r.Error = "start"
		return r.json()
	}
	defer in.Close()
	return probeWarm(in, url, time.Duration(timeoutMs)*time.Millisecond, samples).json()
}

func probeWarm(in *core.Instance, url string, timeout time.Duration, samples int) probeResult {
	r := probeResult{SetupMs: -1, RttMs: -1, Metric: "http"}
	if url == "" {
		url = "https://www.gstatic.com/generate_204"
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	if samples < 1 {
		samples = 1
	} else if samples > 5 {
		samples = 5
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialThrough(ctx, in, network, addr)
	}, MaxIdleConns: 1, MaxIdleConnsPerHost: 1, IdleConnTimeout: timeout}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: timeout}
	deadline := time.Now().Add(timeout)
	one := func() (int64, bool, error) {
		reused := false
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused },
		})
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		t := time.Now()
		resp, err := cl.Do(req)
		if err != nil {
			return -1, false, err
		}
		// drain so the connection goes back to the pool
		var buf [512]byte
		for {
			if _, e := resp.Body.Read(buf[:]); e != nil {
				break
			}
		}
		resp.Body.Close()
		return time.Since(t).Milliseconds(), reused, nil
	}
	ms, _, err := one()
	if err != nil {
		r.Error = "unreachable"
		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			r.Error = "timeout"
		}
		return r
	}
	r.SetupMs = ms
	for i := 0; i < samples && time.Now().Before(deadline); i++ {
		ms, reused, err := one()
		if err != nil {
			break
		}
		if reused { // a new connection would count its handshake again
			r.Samples = append(r.Samples, ms)
		}
	}
	r.RttMs = median(r.Samples)
	return r
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// ProbeIKE measures an IPsec endpoint (IKEv2 or IKEv1 XAuth, the same IKE
// daemon answers both) without connecting: it sends an IKEv2 IKE_SA_INIT
// request to host:port over a protected UDP socket and times the server's
// answer (any response for our SPI: the proposal, a cookie or an error
// notification). No authentication happens and no tunnel is set up; the
// server drops the half-open SA by itself. samples requests, median.
func ProbeIKE(host string, port int, timeoutMs, samples int) string {
	r := probeResult{SetupMs: -1, RttMs: -1, Metric: "ike"}
	if port <= 0 || port > 65535 {
		port = 500
	}
	if samples < 1 {
		samples = 1
	} else if samples > 5 {
		samples = 5
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	d := net.Dialer{Control: protectedControl}
	t0 := time.Now()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		r.Error = "lookup"
		return r.json()
	}
	r.SetupMs = time.Since(t0).Milliseconds() // name lookup
	var ip net.IP
	for _, a := range addrs {
		if a.IP.To4() != nil {
			ip = a.IP
			break
		}
	}
	if ip == nil {
		r.Error = "lookup"
		return r.json()
	}
	dst := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	buf := make([]byte, 4096)
	for i := 0; i < samples && ctx.Err() == nil; i++ {
		// a fresh socket (source port) per sample: no NAT or conntrack
		// state of an earlier request applies
		conn, err := d.DialContext(ctx, "udp4", dst)
		if err != nil {
			break
		}
		pkt, spi := ikeSAInit()
		dl, _ := ctx.Deadline()
		per := time.Now().Add(2 * time.Second)
		if per.After(dl) {
			per = dl
		}
		conn.SetDeadline(per)
		t := time.Now()
		if _, err := conn.Write(pkt); err == nil {
			for {
				n, err := conn.Read(buf)
				if err != nil {
					break
				}
				if n >= 28 && bytes.Equal(buf[:8], spi) && buf[19]&0x20 != 0 { // our SPI, response flag
					r.Samples = append(r.Samples, time.Since(t).Milliseconds())
					break
				}
			}
		}
		conn.Close()
	}
	r.RttMs = median(r.Samples)
	if r.RttMs < 0 {
		r.Error = "timeout"
	}
	return r.json()
}

// ikeSAInit builds an IKEv2 IKE_SA_INIT request (RFC 7296): one IKE
// proposal (AES-CBC-256, HMAC-SHA2-256 PRF and integrity, MODP-2048 — offered
// by every Vaslid IKEv2 core), a KE payload with a random value below the
// group prime and a 32-byte nonce.
func ikeSAInit() ([]byte, []byte) {
	spi := make([]byte, 8)
	rand.Read(spi)
	tf := func(more bool, typ byte, id uint16, attr []byte) []byte {
		b := make([]byte, 8, 8+len(attr))
		if more {
			b[0] = 3
		}
		binary.BigEndian.PutUint16(b[2:], uint16(8+len(attr)))
		b[4] = typ
		binary.BigEndian.PutUint16(b[6:], id)
		return append(b, attr...)
	}
	var tfs []byte
	tfs = append(tfs, tf(true, 1, 12, []byte{0x80, 0x0e, 0x01, 0x00})...) // ENCR_AES_CBC, key length 256
	tfs = append(tfs, tf(true, 2, 5, nil)...)                             // PRF_HMAC_SHA2_256
	tfs = append(tfs, tf(true, 3, 12, nil)...)                            // AUTH_HMAC_SHA2_256_128
	tfs = append(tfs, tf(false, 4, 14, nil)...)                           // MODP 2048
	prop := make([]byte, 8)
	binary.BigEndian.PutUint16(prop[2:], uint16(8+len(tfs)))
	prop[4], prop[5], prop[6], prop[7] = 1, 1, 0, 4 // proposal 1, IKE, no SPI, 4 transforms
	prop = append(prop, tfs...)
	payload := func(next byte, body []byte) []byte {
		b := make([]byte, 4, 4+len(body))
		b[0] = next
		binary.BigEndian.PutUint16(b[2:], uint16(4+len(body)))
		return append(b, body...)
	}
	ke := make([]byte, 4+256)
	binary.BigEndian.PutUint16(ke[0:], 14)
	rand.Read(ke[4:])
	ke[4] = ke[4]&0x7f | 0x01 // 1 < value < p (p starts with 0xff…)
	nonce := make([]byte, 32)
	rand.Read(nonce)
	body := append(append(payload(34, prop), payload(40, ke)...), payload(0, nonce)...)
	h := make([]byte, 28)
	copy(h, spi)
	h[16] = 33   // next payload: SA
	h[17] = 0x20 // version 2.0
	h[18] = 34   // IKE_SA_INIT
	h[19] = 0x08 // initiator
	binary.BigEndian.PutUint32(h[24:], uint32(28+len(body)))
	return append(h, body...), spi
}
