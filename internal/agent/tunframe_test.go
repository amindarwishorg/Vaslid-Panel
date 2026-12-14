package agent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestFrameRoundTrip: frames keep datagram boundaries (lengths 0…65535).
func TestFrameRoundTrip(t *testing.T) {
	var b bytes.Buffer
	wbuf := make([]byte, 65538)
	for _, n := range []int{0, 1, 1420, 1500, 65535} {
		if err := writeFrame(&b, wbuf, bytes.Repeat([]byte{byte(n)}, n)); err != nil {
			t.Fatal(err)
		}
	}
	rbuf := make([]byte, 65536)
	for _, n := range []int{0, 1, 1420, 1500, 65535} {
		p, err := readFrame(&b, rbuf)
		if err != nil || len(p) != n || (n > 0 && p[0] != byte(n)) {
			t.Fatalf("frame %d: %d %v", n, len(p), err)
		}
	}
	if _, err := readFrame(&b, rbuf); err != io.EOF {
		t.Fatalf("end: %v", err)
	}
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p := l.Addr().(*net.TCPAddr).Port
	u, err := net.ListenUDP("udp4", loopback(p))
	if err != nil {
		t.Skip("port pair not free")
	}
	u.Close()
	return p
}

// TestFrameRelayExit wires both sides like the carrier (a TCP pipe stands
// in for Xray): a burst of 3000 full-size datagrams from the "relay
// WireGuard" arrives complete and in order at the "exit WireGuard", and its
// answers come back. Xray's UDP inbound lost ~6 % of such packets.
func TestFrameRelayExit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	relayPort, exitPort, wgPort := freePort(t), freePort(t), freePort(t)
	// "exit WireGuard": udp 127.0.0.1:wgPort; FrameExit listens on tcp exitPort
	wgExit, err := net.ListenUDP("udp4", loopback(wgPort))
	if err != nil {
		t.Fatal(err)
	}
	defer wgExit.Close()
	go FrameExit(ctx, exitPort, wgPort, log)
	// "Xray": tcp 127.0.0.1:relayPort → tcp 127.0.0.1:exitPort
	ln, err := net.Listen("tcp4", loopback(relayPort).String())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			d, err := net.Dial("tcp4", loopback(exitPort).String())
			if err != nil {
				c.Close()
				continue
			}
			go func() { io.Copy(d, c); d.Close() }()
			go func() { io.Copy(c, d); c.Close() }()
		}
	}()
	go FrameRelay(ctx, relayPort, log)
	// "relay WireGuard"
	wgRelay, err := net.DialUDP("udp4", nil, loopback(relayPort))
	if err != nil {
		t.Fatal(err)
	}
	defer wgRelay.Close()
	wgRelay.SetReadBuffer(UDPBufferBytes)
	wgExit.SetReadBuffer(UDPBufferBytes)
	// wait for the stream
	deadline := time.Now().Add(5 * time.Second)
	got := make([]byte, 2048)
	for {
		wgRelay.Write([]byte("hello"))
		wgExit.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if n, _, err := wgExit.ReadFromUDP(got); err == nil && string(got[:n]) == "hello" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no stream")
		}
	}
	const count = 3000
	done := make(chan error, 1)
	go func() {
		var from *net.UDPAddr
		for i := 0; i < count; i++ {
			wgExit.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, f, err := wgExit.ReadFromUDP(got)
			if err != nil {
				done <- fmt.Errorf("after %d: %v", i, err)
				return
			}
			if string(got[:n]) == "hello" {
				i--
				continue
			}
			if n != 1420 || got[0] != byte(i) || got[1] != byte(i>>8) {
				done <- fmt.Errorf("datagram %d: len %d", i, n)
				return
			}
			from = f
		}
		// the exit answers: back to the relay WireGuard
		wgExit.WriteToUDP([]byte("answer"), from)
		done <- nil
	}()
	// every datagram must arrive, in order: the sender is paced so the burst
	// fits loopback UDP buffers capped by net.core.rmem_max (~208 KiB on CI
	// runners; the agent raises it on nodes). A burst of 3000 lost one there.
	p := make([]byte, 1420)
	for i := 0; i < count; i++ {
		p[0], p[1] = byte(i), byte(i>>8)
		if _, err := wgRelay.Write(p); err != nil {
			t.Fatal(err)
		}
		if i%32 == 31 {
			time.Sleep(time.Millisecond)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	wgRelay.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := wgRelay.Read(got)
	if err != nil || string(got[:n]) != "answer" {
		t.Fatalf("answer: %q %v", got[:n], err)
	}
}

// TestEnsureUDPBuffers raises low values, keeps higher ones, reports a change once.
func TestEnsureUDPBuffers(t *testing.T) {
	root := t.TempDir()
	r := &fakeSysctl{root: root}
	a := &Agent{Cfg: Config{SysRoot: root}, Runner: r}
	write := func(k, v string) {
		p := root + "/proc/sys/" + k
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(v+"\n"), 0o644)
	}
	write("net/core/rmem_default", "212992")
	write("net/core/wmem_default", "212992")
	write("net/core/rmem_max", "33554432") // administrator's larger value
	write("net/core/wmem_max", "16777216")
	write("net/core/netdev_max_backlog", "1000")
	if !a.ensureUDPBuffers(context.Background()) {
		t.Fatal("not raised")
	}
	got := strings.Join(r.set, " ")
	if !strings.Contains(got, "net.core.rmem_default=4194304") || !strings.Contains(got, "net.core.netdev_max_backlog=5000") || strings.Contains(got, "rmem_max") {
		t.Fatalf("set %v", r.set)
	}
	r.set = nil
	if a.ensureUDPBuffers(context.Background()) || len(r.set) != 0 {
		t.Fatalf("second run changed %v", r.set)
	}
}

// v1.8.0: in a container the kernel refuses the write while sysctl exits
// 0. Nothing was raised, so the carriers must not restart at every apply.
func TestEnsureUDPBuffersRefusedWrite(t *testing.T) {
	root := t.TempDir()
	r := &fakeSysctl{root: root, readOnly: true}
	a := &Agent{Cfg: Config{SysRoot: root}, Runner: r, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for k, v := range map[string]string{"net/core/rmem_default": "212992", "net/core/wmem_default": "212992", "net/core/rmem_max": "4194304", "net/core/wmem_max": "4194304", "net/core/netdev_max_backlog": "1000"} {
		p := root + "/proc/sys/" + k
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(v+"\n"), 0o644)
	}
	for i := 0; i < 3; i++ {
		if a.ensureUDPBuffers(context.Background()) {
			t.Fatalf("apply %d: a refused write counted as raised (carriers restart)", i+1)
		}
	}
	if len(r.set) == 0 || len(a.udpBufWarned) == 0 {
		t.Fatalf("still tried (%v) and logged (%v)", r.set, a.udpBufWarned)
	}
}

// fakeSysctl applies "sysctl -q -w k=v" to files under root (readOnly: the
// write is refused like in a container, exit status still 0).
type fakeSysctl struct {
	root     string
	set      []string
	readOnly bool
}

func (f *fakeSysctl) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "sysctl" && len(args) == 3 {
		f.set = append(f.set, args[2])
		kv := strings.SplitN(args[2], "=", 2)
		if !f.readOnly {
			os.WriteFile(f.root+"/proc/sys/"+strings.ReplaceAll(kv[0], ".", "/"), []byte(kv[1]), 0o644)
		}
	}
	return nil, nil
}
