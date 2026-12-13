package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"syscall"
	"time"
)

// Framed carrier (v1.7.0): the wg-reality carrier moves the tunnel's
// WireGuard datagrams as a TCP stream through Xray instead of Xray's UDP
// inbound.
//
// Why: Xray gives every UDP inbound "connection" a 16 KiB pipe that discards
// on overflow (app/proxyman/inbound/worker.go). Whenever the REALITY TCP
// stream to the exit stalls for a moment (RTT 150–200 ms, congestion
// window growth), the relay dropped the tunnel's packets (measured: 6 % of
// full-size packets, client WireGuard through the tunnel uploaded at
// 0.2–0.4 Mbit/s or stalled). Over TCP Xray applies back-pressure instead:
// the frame writer blocks and the kernel socket buffer (UDPBufferBytes)
// absorbs the burst; only a real overload drops, at the socket, where the
// inner TCP flows see it as ordinary congestion.
//
//	relay: wg vtS → udp 127.0.0.1:LocalPort ─ framer ─ tcp 127.0.0.1:LocalPort (xray dokodemo tcp) ═REALITY═>
//	exit:  xray freedom → tcp 127.0.0.1:LocalPort ─ framer ─ udp 127.0.0.1:WGPort (wg vtS)
//
// Frame: 2-byte big-endian length, then the datagram (WireGuard packets are
// at most 65535 bytes; the tunnel MTU keeps them near 1500).

// UDPBufferBytes is the receive/send buffer of the framer's UDP socket.
const UDPBufferBytes = 4 << 20

func writeFrame(w io.Writer, buf []byte, p []byte) error {
	if len(p) > 0xffff {
		return nil // cannot happen for WireGuard; dropped like an oversized datagram
	}
	binary.BigEndian.PutUint16(buf[:2], uint16(len(p)))
	n := copy(buf[2:], p)
	_, err := w.Write(buf[:2+n])
	return err
}

func readFrame(r io.Reader, buf []byte) ([]byte, error) {
	if _, err := io.ReadFull(r, buf[:2]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(buf[:2]))
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func setUDPBuffers(c *net.UDPConn) {
	c.SetReadBuffer(UDPBufferBytes)
	c.SetWriteBuffer(UDPBufferBytes)
}

func loopback(port int) *net.UDPAddr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port} }

// FrameRelay runs the relay side: datagrams from the local WireGuard on
// udp 127.0.0.1:port go as frames to tcp 127.0.0.1:port (Xray's TCP
// inbound) and back. The stream is kept up (re-dialled with backoff when
// it ends, so the exit can reach the relay first); datagrams while it is
// down are dropped (WireGuard retransmits its handshake).
func FrameRelay(ctx context.Context, port int, log *slog.Logger) error {
	uc, err := net.ListenUDP("udp4", loopback(port))
	if err != nil {
		return err
	}
	defer uc.Close()
	setUDPBuffers(uc)
	var (
		mu   sync.Mutex
		peer *net.UDPAddr // the WireGuard socket (learned from its packets)
		cur  net.Conn
	)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		uc.Close()
	}()
	// keeps one stream up; frames from the exit go to the local WireGuard
	go func() {
		backoff := 250 * time.Millisecond
		for ctx.Err() == nil {
			d := net.Dialer{Timeout: 5 * time.Second}
			c, err := d.DialContext(ctx, "tcp4", loopback(port).String())
			if err != nil {
				log.Debug("tunframe dial", "err", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				backoff = min(backoff*2, 4*time.Second)
				continue
			}
			backoff = 250 * time.Millisecond
			c.(*net.TCPConn).SetNoDelay(true)
			mu.Lock()
			cur = c
			mu.Unlock()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			buf := make([]byte, 65536)
			for {
				p, err := readFrame(c, buf)
				if err != nil {
					break
				}
				mu.Lock()
				to := peer
				mu.Unlock()
				if to != nil {
					uc.WriteToUDP(p, to)
				}
			}
			stop()
			c.Close()
			mu.Lock()
			if cur == c {
				cur = nil
			}
			mu.Unlock()
		}
	}()
	rbuf := make([]byte, 65536)
	wbuf := make([]byte, 65538)
	for {
		n, from, err := uc.ReadFromUDP(rbuf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			continue
		}
		if !from.IP.IsLoopback() {
			continue // only the node's own WireGuard
		}
		mu.Lock()
		peer = from
		c := cur
		mu.Unlock()
		if c == nil {
			continue // stream down: dropped
		}
		// blocking write: back-pressure (the socket buffer absorbs bursts)
		c.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if err := writeFrame(c, wbuf, rbuf[:n]); err != nil {
			c.Close() // the reader goroutine re-dials
		}
	}
}

// FrameExit runs the exit side: TCP streams on 127.0.0.1:listen (from the
// carrier's Xray) carry frames to the local WireGuard at udp
// 127.0.0.1:wgPort and its answers back. The newest stream wins (the relay
// re-dials after a carrier restart); older ones are closed.
func FrameExit(ctx context.Context, listen, wgPort int, log *slog.Logger) error {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: listen})
	if err != nil {
		return err
	}
	defer ln.Close()
	go func() { <-ctx.Done(); ln.Close() }()
	var mu sync.Mutex
	var cur net.Conn
	for {
		c, err := ln.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			continue
		}
		c.SetNoDelay(true)
		mu.Lock()
		if cur != nil {
			cur.Close()
		}
		cur = c
		mu.Unlock()
		go frameExitConn(ctx, c, wgPort, log)
	}
}

func frameExitConn(ctx context.Context, c net.Conn, port int, log *slog.Logger) {
	defer c.Close()
	// a connected socket to the WireGuard port: its answers come back here
	uc, err := net.DialUDP("udp4", nil, loopback(port))
	if err != nil {
		log.Warn("tunframe udp", "err", err)
		return
	}
	defer uc.Close()
	setUDPBuffers(uc)
	go func() {
		buf := make([]byte, 65536)
		wbuf := make([]byte, 65538)
		for {
			n, err := uc.Read(buf)
			if err != nil {
				var se syscall.Errno
				if errors.As(err, &se) && se == syscall.ECONNREFUSED {
					continue // WireGuard restarting
				}
				c.Close()
				return
			}
			c.SetWriteDeadline(time.Now().Add(15 * time.Second))
			if writeFrame(c, wbuf, buf[:n]) != nil {
				c.Close()
				return
			}
		}
	}()
	buf := make([]byte, 65536)
	for {
		p, err := readFrame(c, buf)
		if err != nil {
			uc.Close()
			return
		}
		uc.Write(p)
	}
}
