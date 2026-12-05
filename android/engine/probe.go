package engine

import (
	"context"
	"net"
	"net/http"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

func dialVia(ctx context.Context, in *core.Instance, network, addr string) (net.Conn, error) {
	dest, err := xnet.ParseDestination(network + ":" + addr)
	if err != nil {
		return nil, err
	}
	return core.Dial(ctx, in, dest)
}

// probeThrough fetches url through the instance: the delay is the time to
// the response headers of the second request (the first warms the
// connection: handshake times are reported separately by the app).
func probeThrough(in *core.Instance, url string, timeout time.Duration) (int64, error) {
	if url == "" {
		url = "https://www.gstatic.com/generate_204"
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialThrough(ctx, in, network, addr)
	}, MaxIdleConns: 1, IdleConnTimeout: timeout}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: timeout}
	start := time.Now()
	resp, err := c.Get(url)
	if err != nil {
		return -1, err
	}
	resp.Body.Close()
	return time.Since(start).Milliseconds(), nil
}
