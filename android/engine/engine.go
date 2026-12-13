// Package engine is the VPN engine of the Vaslid VPN app: Xray-core
// (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, WireGuard) behind the
// Android VpnService TUN. Built with gomobile into an AAR (see
// android/README.md); the exported API uses only gomobile-safe types.
//
// The app passes the endpoint as the panel's /api/app/v1/config returns it
// (AppEndpoint JSON) plus options; BuildConfig turns that into a full Xray
// configuration. Config building lives here (not in Kotlin) so that Go tests
// validate every variant against Xray's own parser.
package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport/internet"

	_ "github.com/xtls/xray-core/main/distro/all"
)

// Platform is implemented by the app (VpnService).
type Platform interface {
	// Protect excludes a socket from the VPN (VpnService.protect).
	Protect(fd int) bool
	// Log receives engine messages (level: 0 debug … 3 error); never
	// passed secrets.
	Log(level int, msg string)
}

var (
	mu   sync.Mutex
	inst *core.Instance
	// plat is read by socket hooks that run while mu is held (Start):
	// never take mu there
	plat     atomic.Pointer[platformBox]
	regOnce  sync.Once
	startAt  time.Time
	lastUp   int64
	lastDown int64
)

// Version reports the engine and Xray versions.
func Version() string {
	return "vaslid-engine 1 / Xray " + core.Version()
}

// registerProtect installs the socket hooks once: every socket Xray opens
// (TCP and UDP, dial and listen) is protected before use, so the tunnel's
// own traffic never loops into the TUN.
func registerProtect() {
	regOnce.Do(func() {
		ctl := protectedControl
		internet.RegisterDialerController(ctl)
		internet.RegisterListenerController(ctl)
	})
}

// Validate checks a full Xray JSON configuration without starting it ("" =
// valid, otherwise the error text).
func Validate(configJSON string) string {
	cfg, err := core.LoadConfig("json", bytes.NewReader([]byte(configJSON)))
	if err != nil {
		return err.Error()
	}
	in, err := core.New(cfg)
	if err != nil {
		return err.Error()
	}
	in.Close()
	return ""
}

// Start runs a configuration on the TUN file descriptor (tunFd < 0: no TUN,
// for tests). An engine already running is stopped first.
func Start(configJSON string, tunFd int, p Platform) error {
	mu.Lock()
	defer mu.Unlock()
	if inst != nil {
		closeTunStack(inst)
		inst.Close()
		inst = nil
	}
	plat.Store(&platformBox{p})
	registerProtect()
	if tunFd >= 0 {
		os.Setenv(platform.TunFdKey, strconv.Itoa(tunFd))
	}
	// phones: keep the heap small (the VPN service runs for days)
	debug.SetGCPercent(20)
	debug.SetMemoryLimit(96 << 20)
	configJSON = pinWireGuardPeers(configJSON)
	cfg, err := core.LoadConfig("json", bytes.NewReader([]byte(configJSON)))
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	in, err := core.New(cfg)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	if err := in.Start(); err != nil {
		in.Close()
		return fmt.Errorf("start: %w", err)
	}
	inst, startAt, lastUp, lastDown = in, time.Now(), 0, 0
	logf(1, "engine started")
	return nil
}

// Stop stops the engine (no error when not running).
func Stop() error {
	mu.Lock()
	defer mu.Unlock()
	if inst == nil {
		return nil
	}
	closeTunStack(inst)
	err := inst.Close()
	inst = nil
	logf(1, "engine stopped")
	// the platform stays attached: a restart (network change, reconnect)
	// must never let a socket out unprotected, or it goes into the TUN and
	// loops (and Go's resolver would make later lookups wait for it).
	// Detach when the VpnService goes away.
	debug.FreeOSMemory()
	return err
}

// Attach sets the platform without starting an engine (v1.4.0): the
// VpnService calls it when it is created, so the sockets of probes are
// protected also while the tunnel is not Xray's (strongSwan helper). Before,
// only Start set it: after a switch to IPsec (service recreated, Detach)
// probes went through the IPsec tunnel and showed its delay.
func Attach(p Platform) {
	if p != nil {
		plat.Store(&platformBox{p})
	}
}

// Detach forgets the platform (the VpnService is being destroyed): later
// sockets (probes without VPN) are not protected, which they do not need.
func Detach() {
	plat.Store(nil)
}

// Running reports whether an instance is up.
func Running() bool {
	mu.Lock()
	defer mu.Unlock()
	return inst != nil
}

type platformBox struct{ p Platform }

func logf(level int, f string, a ...any) {
	if b := plat.Load(); b != nil && b.p != nil {
		b.p.Log(level, fmt.Sprintf(f, a...))
	}
}

// Stats returns the proxy traffic since start as JSON
// {"up":n,"down":n,"up_rate":bps,"down_rate":bps,"uptime":s}; rates since
// the previous call.
func Stats() string {
	mu.Lock()
	defer mu.Unlock()
	if inst == nil {
		return `{"up":0,"down":0,"up_rate":0,"down_rate":0,"uptime":0}`
	}
	m, _ := inst.GetFeature(stats.ManagerType()).(stats.Manager)
	var up, down int64
	if m != nil {
		if c := m.GetCounter("outbound>>>proxy>>>traffic>>>uplink"); c != nil {
			up = c.Value()
		}
		if c := m.GetCounter("outbound>>>proxy>>>traffic>>>downlink"); c != nil {
			down = c.Value()
		}
	}
	r := map[string]int64{"up": up, "down": down, "up_rate": up - lastUp, "down_rate": down - lastDown, "uptime": int64(time.Since(startAt).Seconds())}
	lastUp, lastDown = up, down
	b, _ := json.Marshal(r)
	return string(b)
}

// Probe measures the delay of an endpoint: it starts a separate instance
// with only that outbound and fetches url through it (HTTP 204 page).
// Returns milliseconds, or -1 with the error in the log.
func Probe(endpointJSON, url string, timeoutMs int) int64 {
	cfg, err := BuildConfig(endpointJSON, `{"tun":false,"no_inbound":true}`)
	if err != nil {
		logf(2, "probe: %v", err)
		return -1
	}
	registerProtect()
	cfg = pinWireGuardPeers(cfg)
	c, err := core.LoadConfig("json", bytes.NewReader([]byte(cfg)))
	if err != nil {
		logf(2, "probe: %v", err)
		return -1
	}
	in, err := core.New(c)
	if err != nil {
		logf(2, "probe: %v", err)
		return -1
	}
	if err := in.Start(); err != nil {
		in.Close()
		logf(2, "probe: %v", err)
		return -1
	}
	defer in.Close()
	ms, err := probeThrough(in, url, time.Duration(timeoutMs)*time.Millisecond)
	if err != nil {
		logf(2, "probe: %v", err)
		return -1
	}
	return ms
}

// dialThrough dials addr through an instance's default outbound.
func dialThrough(ctx context.Context, in *core.Instance, network, addr string) (net.Conn, error) {
	return dialVia(ctx, in, network, addr)
}

// Check fetches url (an HTTP 204 page) through the running engine's proxy
// outbound and returns milliseconds, or -1. The app verifies a connection
// with it: the request leaves through the tunnel by construction, and the
// name is resolved by the server (no local DNS cache can make it fail
// after a network change).
func Check(url string, timeoutMs int) int64 {
	mu.Lock()
	in := inst
	mu.Unlock()
	if in == nil {
		return -1
	}
	ms, err := probeThrough(in, url, time.Duration(timeoutMs)*time.Millisecond)
	if err != nil {
		logf(1, "check: %v", err)
		return -1
	}
	return ms
}
