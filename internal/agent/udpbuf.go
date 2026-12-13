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
		if _, err := a.Runner.Run(ctx, "sysctl", "-q", "-w", key+"="+kv[1]); err == nil {
			raised = true
		}
	}
	return raised
}
