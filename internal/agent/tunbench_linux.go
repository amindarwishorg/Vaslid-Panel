package agent

import (
	"net"
	"syscall"
	"time"
)

// udpDFEcho sends one payload of n bytes with "don't fragment" through the
// tunnel to the peer's probe responder and reports whether it came back.
func udpDFEcho(local, peer string, n int) bool {
	c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(local)}, &net.UDPAddr{IP: net.ParseIP(peer), Port: tunProbePort})
	if err != nil {
		return false
	}
	defer c.Close()
	if raw, err := c.SyscallConn(); err == nil {
		raw.Control(func(fd uintptr) {
			syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_PROBE)
		})
	}
	buf := make([]byte, n)
	for i := 0; i < 8 && i < n; i++ {
		buf[i] = byte(i + 1)
	}
	for try := 0; try < 2; try++ {
		if _, err := c.Write(buf); err != nil {
			return false
		}
		c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		in := make([]byte, n+64)
		if k, err := c.Read(in); err == nil && k == n {
			return true
		}
	}
	return false
}
