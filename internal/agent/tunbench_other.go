//go:build !linux

package agent

// udpDFEcho: the MTU search needs Linux (IP_MTU_DISCOVER).
func udpDFEcho(local, peer string, n int) bool { return false }
