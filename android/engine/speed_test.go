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

// A slow link: the download alone would outlast the budget. It stops at its
// share of the time with a partial (still measured) result, and the upload
// is measured too (v1.8.0: before, the upload was never run on slow links).
func TestSpeedViaSlowLinkStillMeasuresUpload(t *testing.T) {
	var gotUp atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			n, _ := io.Copy(io.Discard, r.Body)
			gotUp.Store(n)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(10<<20))
		buf := make([]byte, 16<<10)
		for i := 0; i < 640; i++ { // 10 MiB at ~160 kB/s: far longer than the budget
			if _, err := w.Write(buf); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(100 * time.Millisecond)
		}
	}))
	defer srv.Close()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	t0 := time.Now()
	r := speedVia(dial, srv.URL, srv.URL, 10<<20, 1<<20, 4*time.Second)
	if el := time.Since(t0); el > 5*time.Second {
		t.Fatalf("took %v, budget 4s", el)
	}
	if r.DownBps <= 0 || r.DownBytes <= 0 || r.DownBytes >= 10<<20 {
		t.Fatalf("download should stop early with a measured partial result: %+v", r)
	}
	if r.UpBps <= 0 || r.UpBytes != 1<<20 || gotUp.Load() != 1<<20 {
		t.Fatalf("upload not measured on a slow link: %+v up=%d", r, gotUp.Load())
	}
}
