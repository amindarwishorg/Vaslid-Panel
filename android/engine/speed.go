package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/xtls/xray-core/core"
)

// Speed test (v1.8.0, app 1.5.0): an optional, user-started measurement of
// one endpoint. Like ProbeDetail it runs a separate engine instance whose
// sockets are protected: the running VPN is neither used nor touched, the
// kill switch stays as it is. It is real traffic through the user's own
// endpoint, so the server counts it in the user's quota like any other
// (no exemption). Hard caps keep it small: at most speedMaxDown bytes down,
// speedMaxUp up and speedMaxTime in all; it stops at whichever comes first.

const (
	speedMaxDown = 25 << 20
	speedMaxUp   = 5 << 20
	speedMaxTime = 20 * time.Second
	downShare    = 60 // percent of the time left after the warm-up that the download may use
)

type speedResult struct {
	DownBps   int64  `json:"down_bps"` // bits per second, -1 = not measured
	UpBps     int64  `json:"up_bps"`
	DownBytes int64  `json:"down_bytes"`
	UpBytes   int64  `json:"up_bytes"`
	Error     string `json:"error,omitempty"`
}

func (r speedResult) json() string {
	b, _ := json.Marshal(r)
	return string(b)
}

// SpeedTest measures download (GET downURL) and upload (POST of upBytes to
// upURL) through endpointJSON. Byte counts are capped (see above); 0 skips
// that direction.
func SpeedTest(endpointJSON, downURL, upURL string, downBytes, upBytes, timeoutMs int) string {
	cfg, err := BuildConfig(endpointJSON, `{"tun":false,"no_inbound":true}`)
	if err != nil {
		return speedResult{DownBps: -1, UpBps: -1, Error: "config"}.json()
	}
	registerProtect()
	cfg = pinWireGuardPeers(cfg)
	c, err := core.LoadConfig("json", bytes.NewReader([]byte(cfg)))
	if err != nil {
		return speedResult{DownBps: -1, UpBps: -1, Error: "config"}.json()
	}
	in, err := core.New(c)
	if err != nil {
		return speedResult{DownBps: -1, UpBps: -1, Error: "config"}.json()
	}
	if err := in.Start(); err != nil {
		in.Close()
		return speedResult{DownBps: -1, UpBps: -1, Error: "start"}.json()
	}
	defer in.Close()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialThrough(ctx, in, network, addr)
	}
	return speedVia(dial, downURL, upURL, int64(downBytes), int64(upBytes), time.Duration(timeoutMs)*time.Millisecond).json()
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func speedVia(dial dialFunc, downURL, upURL string, down, up int64, timeout time.Duration) speedResult {
	r := speedResult{DownBps: -1, UpBps: -1}
	down = min(max(down, 0), speedMaxDown)
	up = min(max(up, 0), speedMaxUp)
	if timeout <= 0 || timeout > speedMaxTime {
		timeout = speedMaxTime
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	tr := &http.Transport{DialContext: dial, MaxIdleConns: 1, DisableCompression: true}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr}
	// a warm-up request so the handshakes do not count as transfer time
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, downURL, nil); err == nil && down > 0 {
		if resp, err := cl.Do(withRange(req)); err == nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
		} else {
			r.Error = errCode(err)
			return r
		}
	}
	if down > 0 {
		// On a slow link the download would use the whole budget and the
		// upload would never be measured: the download gets at most
		// downShare of the time left, and what it moved by then counts.
		dctx, dcancel := ctx, context.CancelFunc(func() {})
		if dl, ok := ctx.Deadline(); ok && up > 0 {
			dctx, dcancel = context.WithDeadline(ctx, time.Now().Add(time.Until(dl)*downShare/100))
		}
		req, _ := http.NewRequestWithContext(dctx, http.MethodGet, downURL, nil)
		t := time.Now()
		resp, err := cl.Do(req)
		if err != nil {
			dcancel()
			r.Error = errCode(err)
			return r
		}
		n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, down))
		resp.Body.Close()
		dcancel()
		r.DownBytes = n
		if d := time.Since(t); n > 0 && d > 0 {
			r.DownBps = int64(float64(n*8) / d.Seconds())
		}
	}
	if up > 0 && ctx.Err() == nil {
		body := &countReader{n: up}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, upURL, body)
		req.ContentLength = up
		req.Header.Set("Content-Type", "application/octet-stream")
		t := time.Now()
		resp, err := cl.Do(req)
		r.UpBytes = body.read
		if err == nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
		}
		if d := time.Since(t); body.read > 0 && d > 0 && (err == nil || ctx.Err() != nil) {
			r.UpBps = int64(float64(body.read*8) / d.Seconds())
		} else if err != nil && r.Error == "" {
			r.Error = errCode(err)
		}
	}
	return r
}

// withRange asks for a small first answer where the server supports it.
func withRange(req *http.Request) *http.Request {
	req.Header.Set("Range", "bytes=0-65535")
	return req
}

func errCode(err error) string {
	if isTimeout(err) || err == context.DeadlineExceeded {
		return "timeout"
	}
	return "unreachable"
}

// countReader sends n zero bytes and counts what was read.
type countReader struct{ n, read int64 }

func (c *countReader) Read(p []byte) (int, error) {
	if c.read >= c.n {
		return 0, io.EOF
	}
	k := int64(len(p))
	if rest := c.n - c.read; k > rest {
		k = rest
	}
	clear(p[:k])
	c.read += k
	return int(k), nil
}
