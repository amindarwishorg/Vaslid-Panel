package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Tunnel benchmark (v1.4.0): measures one engine between this relay and an
// exit node on a temporary tunnel (benchmark slots 16001–16100: own
// interface and inner /30, no forwarding rule, no routing table, torn down
// afterwards). Controlled load: at most 4 TCP streams for `seconds`
// (≤ 10) per direction, 50 probe packets, a short MTU search.

const (
	benchDataPort   = 51898 // TCP throughput responder (inner address; direct: every address)
	benchDirectPort = 51897 // TCP throughput and UDP echo of the direct path (every address)
	benchStreams    = 4
)

type benchState struct {
	// a run is asynchronous (it may take longer than one HTTP request):
	// "run" starts it, "result" returns it when done
	rmu     sync.Mutex
	running bool
	result  *contract.TunnelBenchResult

	mu      sync.Mutex
	spec    *contract.TunnelSpec // exit side: the temporary tunnel
	ln      []net.Listener
	probe   *net.UDPConn
	cpu0    cpuSample
	timer   *time.Timer
	started time.Time
}

type cpuSample struct{ busy, total uint64 }

func readCPU() cpuSample {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuSample{}
	}
	line := strings.SplitN(string(b), "\n", 2)[0]
	f := strings.Fields(line)
	var s cpuSample
	for i, x := range f[1:] {
		v, _ := strconv.ParseUint(x, 10, 64)
		s.total += v
		if i != 3 && i != 4 { // idle, iowait
			s.busy += v
		}
	}
	return s
}

func cpuSince(a cpuSample) float64 {
	b := readCPU()
	if b.total <= a.total {
		return 0
	}
	return 100 * float64(b.busy-a.busy) / float64(b.total-a.total)
}

// TunnelBench handles POST /v1/tunnel/bench.
func (a *Agent) TunnelBench(ctx context.Context, req contract.TunnelBenchRequest) (any, error) {
	if req.Seconds < 2 || req.Seconds > 10 {
		req.Seconds = 5
	}
	switch req.Action {
	case "listen":
		return nil, a.benchListen(ctx, req)
	case "stop":
		return map[string]float64{"cpu": a.benchStop(ctx)}, nil
	case "run":
		b := a.bench
		b.rmu.Lock()
		defer b.rmu.Unlock()
		if b.running {
			return nil, errors.New("a benchmark is running")
		}
		b.running, b.result = true, nil
		go func() {
			r := a.benchRun(context.Background(), req)
			b.rmu.Lock()
			b.running, b.result = false, &r
			b.rmu.Unlock()
		}()
		return map[string]bool{"started": true}, nil
	case "result":
		b := a.bench
		b.rmu.Lock()
		defer b.rmu.Unlock()
		return map[string]any{"done": !b.running && b.result != nil, "result": b.result}, nil
	}
	return nil, errors.New("action")
}

// benchUp brings up the temporary tunnel end (no forwarding rules).
func (a *Agent) benchUp(ctx context.Context, t contract.TunnelSpec) error {
	if t.Slot <= tunMaxSlot {
		return errors.New("not a benchmark slot")
	}
	if err := validTunnel(t, true); err != nil {
		return err
	}
	os.MkdirAll(a.tunDir(), 0o700)
	switch t.Engine {
	case contract.TunnelWireGuard:
		return a.tunWireGuard(ctx, t)
	case contract.TunnelIPsec:
		if err := a.tunXFRM(ctx, t, DetectMainIface(ctx, a.Runner)); err != nil {
			return err
		}
		a.tun.mu.Lock()
		a.tun.bench = &t
		specs := a.ipsecSpecsLocked()
		a.tun.mu.Unlock()
		return a.tunSwan(ctx, specs)
	}
	return errors.New("engine")
}

func (a *Agent) benchDown(ctx context.Context, t contract.TunnelSpec) {
	a.Runner.Run(ctx, "ip", "link", "del", tunIface(t.Slot))
	os.Remove(a.tunDir() + "/" + tunIface(t.Slot) + ".conf")
	if t.Engine == contract.TunnelIPsec {
		a.tun.mu.Lock()
		a.tun.bench = nil
		specs := a.ipsecSpecsLocked()
		a.tun.mu.Unlock()
		a.tunSwan(ctx, specs)
	}
}

// ipsecSpecsLocked: the IPsec tunnels the daemon must run (applied + benchmark).
func (a *Agent) ipsecSpecsLocked() []contract.TunnelSpec {
	var out []contract.TunnelSpec
	for _, t := range a.tun.applied {
		if t.Engine == contract.TunnelIPsec {
			out = append(out, t)
		}
	}
	if a.tun.bench != nil {
		out = append(out, *a.tun.bench)
	}
	return out
}

func (a *Agent) benchListen(ctx context.Context, req contract.TunnelBenchRequest) error {
	b := a.bench
	b.mu.Lock()
	defer b.mu.Unlock()
	a.benchStopLocked(ctx)
	t := req.Spec
	direct := t.Engine == "direct" // the underlay alone: responders only
	if !direct {
		if err := a.benchUp(ctx, t); err != nil {
			a.benchDown(ctx, t)
			return err
		}
	}
	b.spec = &t
	serve := func(addr string) {
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			return
		}
		b.ln = append(b.ln, ln)
		go benchServe(ln, time.Duration(req.Seconds)*time.Second)
	}
	if !direct {
		serve(net.JoinHostPort(t.InnerLocal, strconv.Itoa(benchDataPort)))
	}
	serve(":" + strconv.Itoa(benchDirectPort))
	// direct probes: their own port (51899 is bound per tunnel on the
	// inner addresses, a wildcard bind there would fail)
	if c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: benchDirectPort}); err == nil {
		b.probe = c
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := c.ReadFromUDP(buf)
				if err != nil {
					return
				}
				c.WriteToUDP(buf[:n], from)
			}
		}()
	}
	a.tun.mu.Lock()
	a.tunProbeResponders(a.benchAndApplied())
	a.tun.mu.Unlock()
	b.cpu0, b.started = readCPU(), time.Now()
	// never left running: the panel's stop or this timer
	b.timer = time.AfterFunc(time.Duration(req.Seconds*3+180)*time.Second, func() { a.benchStop(context.Background()) })
	return nil
}

func (a *Agent) benchAndApplied() map[int]contract.TunnelSpec {
	m := map[int]contract.TunnelSpec{}
	for k, v := range a.tun.applied {
		m[k] = v
	}
	if s := a.bench.spec; s != nil {
		m[s.Slot] = *s
	}
	return m
}

func (a *Agent) benchStop(ctx context.Context) float64 {
	b := a.bench
	b.mu.Lock()
	defer b.mu.Unlock()
	return a.benchStopLocked(ctx)
}

func (a *Agent) benchStopLocked(ctx context.Context) float64 {
	b := a.bench
	if b.spec == nil {
		return 0
	}
	cpu := cpuSince(b.cpu0)
	for _, l := range b.ln {
		l.Close()
	}
	b.ln = nil
	if b.probe != nil {
		b.probe.Close()
		b.probe = nil
	}
	if b.timer != nil {
		b.timer.Stop()
	}
	t := *b.spec
	b.spec = nil
	if t.Engine != "direct" {
		a.benchDown(ctx, t)
	}
	a.tun.mu.Lock()
	a.tunProbeResponders(a.tun.applied)
	a.tun.mu.Unlock()
	return cpu
}

// benchServe: a connection starts with 'U' (the client sends, the server
// answers the byte count when the client stops) or 'D' (the server sends
// for the given time).
func benchServe(ln net.Listener, d time.Duration) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(d + 20*time.Second))
			var mode [1]byte
			if _, err := io.ReadFull(c, mode[:]); err != nil {
				return
			}
			switch mode[0] {
			case 'U':
				n, _ := io.Copy(io.Discard, c)
				var out [8]byte
				binary.BigEndian.PutUint64(out[:], uint64(n))
				c.Write(out[:])
			case 'D':
				buf := make([]byte, 64<<10)
				end := time.Now().Add(d)
				for time.Now().Before(end) {
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			}
		}()
	}
}

// benchTCP runs `streams` connections up ('U') or down ('D') for d and
// returns Mbit/s (bytes the receiver got).
func benchTCP(local, addr string, mode byte, streams int, d time.Duration) float64 {
	var total atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dl := net.Dialer{Timeout: 5 * time.Second}
			if local != "" {
				dl.LocalAddr = &net.TCPAddr{IP: net.ParseIP(local)}
			}
			c, err := dl.Dial("tcp4", addr)
			if err != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(d + 15*time.Second))
			if _, err := c.Write([]byte{mode}); err != nil {
				return
			}
			if mode == 'U' {
				buf := make([]byte, 64<<10)
				end := time.Now().Add(d)
				for time.Now().Before(end) {
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
				c.(*net.TCPConn).CloseWrite()
				var out [8]byte
				if _, err := io.ReadFull(c, out[:]); err == nil {
					total.Add(int64(binary.BigEndian.Uint64(out[:])))
				}
			} else {
				n, _ := io.Copy(io.Discard, c)
				total.Add(n)
			}
		}()
	}
	wg.Wait()
	secs := time.Since(start).Seconds()
	if mode == 'U' {
		secs = d.Seconds() // the server counted what arrived while we sent for d
	}
	if secs <= 0 {
		return 0
	}
	return float64(total.Load()) * 8 / secs / 1e6
}

// benchRun (relay side): bring the engine up, wait for it, measure, tear down.
func (a *Agent) benchRun(ctx context.Context, req contract.TunnelBenchRequest) contract.TunnelBenchResult {
	t := req.Spec
	d := time.Duration(req.Seconds) * time.Second
	r := contract.TunnelBenchResult{Engine: t.Engine}
	if t.Engine == "direct" {
		// the underlay without a tunnel: the exit's responders on its address
		host := req.DirectAddr
		if net.ParseIP(host) == nil {
			r.Error = "direct address"
			return r
		}
		r.RTTms, r.JitterMs, r.Loss = tunProbePortN("", host, benchDirectPort, 50, 20*time.Millisecond)
		addr := net.JoinHostPort(host, strconv.Itoa(benchDirectPort))
		c0 := readCPU()
		r.UpMbps = benchTCP("", addr, 'U', benchStreams, d)
		r.DownMbps = benchTCP("", addr, 'D', benchStreams, d)
		r.BidiMbps = benchBidi("", addr, d)
		r.CPURelay = cpuSince(c0)
		r.MTU, r.OK = 1500, r.Loss < 1 && (r.UpMbps > 0 || r.DownMbps > 0)
		if !r.OK {
			r.Error = "exit unreachable directly (UDP/TCP 51897)"
		}
		return r
	}
	b := a.bench
	b.mu.Lock()
	defer b.mu.Unlock()
	start := time.Now()
	if err := a.benchUp(ctx, t); err != nil {
		r.Error = err.Error()
		a.benchDown(ctx, t)
		return r
	}
	defer a.benchDown(context.Background(), t)
	// handshake: until a probe answers (up to 20 s)
	for time.Since(start) < 20*time.Second {
		if _, _, loss := tunProbe(t.InnerLocal, t.InnerPeer, 1, 200*time.Millisecond); loss < 1 {
			r.HandshakeMs = time.Since(start).Milliseconds()
			break
		}
	}
	if r.HandshakeMs == 0 {
		r.Error = "no handshake within 20 s"
		return r
	}
	r.RTTms, r.JitterMs, r.Loss = tunProbe(t.InnerLocal, t.InnerPeer, 50, 20*time.Millisecond)
	r.MTU = benchMTU(t.InnerLocal, t.InnerPeer, t.MTU)
	addr := net.JoinHostPort(t.InnerPeer, strconv.Itoa(benchDataPort))
	c0 := readCPU()
	r.UpMbps = benchTCP(t.InnerLocal, addr, 'U', benchStreams, d)
	r.DownMbps = benchTCP(t.InnerLocal, addr, 'D', benchStreams, d)
	r.BidiMbps = benchBidi(t.InnerLocal, addr, d)
	r.CPURelay = cpuSince(c0)
	if t.Engine == contract.TunnelWireGuard {
		r.Overhead = 60 // IPv4 20 + UDP 8 + WireGuard 32
	} else {
		r.Overhead = 73 // IPv4 20 + UDP 8 + ESP 8 + IV 8 + ICV 16 + pad/trailer ≈ 13
	}
	r.OK = r.UpMbps > 0 && r.DownMbps > 0
	if !r.OK {
		r.Error = fmt.Sprintf("no throughput through the tunnel (up %.1f, down %.1f)", r.UpMbps, r.DownMbps)
	}
	return r
}

func benchBidi(local, addr string, d time.Duration) float64 {
	var up, down float64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); up = benchTCP(local, addr, 'U', benchStreams/2, d) }()
	go func() { defer wg.Done(); down = benchTCP(local, addr, 'D', benchStreams/2, d) }()
	wg.Wait()
	return up + down
}

// benchMTU finds the largest IP packet that crosses the tunnel unfragmented.
func benchMTU(local, peer string, max int) int {
	lo, hi, best := 576, max, 0
	for lo <= hi {
		mid := (lo + hi) / 2
		if udpDFEcho(local, peer, mid-28) {
			best, lo = mid, mid+1
		} else {
			hi = mid - 1
		}
	}
	return best
}
