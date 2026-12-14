package engine

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// The speed test stops at its byte caps and its time limit, and measures both ways.
func TestSpeedViaCapsAndMeasures(t *testing.T) {
	var gotUp atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			n, _ := io.Copy(io.Discard, r.Body)
			gotUp.Store(n)
			return
		}
		size := int64(100 << 20) // more than any cap
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		buf := make([]byte, 32<<10)
		for sent := int64(0); sent < size; sent += int64(len(buf)) {
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	r := speedVia(dial, srv.URL, srv.URL, 3<<20, 1<<20, 10*time.Second)
	if r.Error != "" || r.DownBytes != 3<<20 || r.DownBps <= 0 || r.UpBytes != 1<<20 || r.UpBps <= 0 || gotUp.Load() != 1<<20 {
		t.Fatalf("%+v up=%d", r, gotUp.Load())
	}
	// asking for more than the caps is clipped
	r = speedVia(dial, srv.URL, srv.URL, 1<<30, 1<<30, 10*time.Second)
	if r.DownBytes > speedMaxDown || r.UpBytes > speedMaxUp {
		t.Fatalf("caps not applied: %+v", r)
	}
	// an unreachable server is an error, nothing measured
	r = speedVia(dial, "http://127.0.0.1:1/", "http://127.0.0.1:1/", 1<<20, 1<<20, 2*time.Second)
	if r.Error == "" || r.DownBps != -1 {
		t.Fatalf("unreachable: %+v", r)
	}
}
