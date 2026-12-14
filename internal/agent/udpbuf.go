package agent

import (
	"context"
	"os"
	"strconv"
	"strings"
)

// UDP socket buffer defaults (v1.7.0). The tunnel carriers (Xray, Hysteria)
// and the proxies' UDP sockets do not size their buffers themselves, so they
// get net.core.rmem_default (212992 bytes): kernel WireGuard hands them a
// whole burst at once and the rest was dropped (measured on the relay and
// the exit: UdpRcvbufErrors, 2000–13000 drops per socket; client WireGuard
// through a wg-hysteria2 tunnel uploaded nothing, wg-reality downloads
// stalled). Raised only, never lowered (an administrator's larger value
// stays); memory is used only while a socket really queues data.
var udpBufferSysctls = [][2]string{
	{"net/core/rmem_default", "4194304"},
	{"net/core/wmem_default", "1048576"},
	{"net/core/rmem_max", "16777216"},
	{"net/core/wmem_max", "16777216"},
	{"net/core/netdev_max_backlog", "5000"},
}

// ensureUDPBuffers raises the values below their target; true when one
// was changed (sockets created before keep their old size).
func (a *Agent) ensureUDPBuffers(ctx context.Context) bool {
	raised := false
	for _, kv := range udpBufferSysctls {
		p := a.Cfg.sys("/proc/sys/" + kv[0])
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		cur, err1 := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		want, _ := strconv.ParseInt(kv[1], 10, 64)
		if err1 != nil || cur >= want {
			continue
		}
		key := strings.ReplaceAll(kv[0], "/", ".")
		if _, err := a.Runner.Run(ctx, "sysctl", "-q", "-w", key+"="+kv[1]); err != nil {
			continue
		}
		// v1.8.0: what the kernel really holds now. sysctl exits 0 when the
		// write is refused (EPERM in an LXC/LXD/OpenVZ container, where
		// net.core.*mem_max belong to the host): the agent counted that as
		// raised at every apply and restarted every tunnel carrier each
		// time (AWS simulation in LXD: 23 carrier restarts an hour, one
		// per shared-speed change, each a 5-30 s outage of the tunnel).
		if b, err := os.ReadFile(p); err == nil {
			if now, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil && now > cur {
				raised = true
				continue
			}
		}
		if a.Log != nil && !a.udpBufWarned[key] {
			if a.udpBufWarned == nil {
				a.udpBufWarned = map[string]bool{}
			}
			a.udpBufWarned[key] = true
			a.Log.Warn("cannot raise a UDP buffer limit (container or locked kernel setting): tunnels keep the current value", "sysctl", key, "value", cur, "wanted", want)
		}
	}
	return raised
}
