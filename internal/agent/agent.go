package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/certs"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/telemetry"
	"github.com/amindarwishorg/vaslid-panel/internal/version"
)

// Config holds agent paths and settings (from /etc/vaslid-agent/agent.json).
type Config struct {
	PanelURL   string `json:"panel_url"`
	ListenPort int    `json:"listen_port"`
	NodeID     int64  `json:"node_id"`
	EtcDir     string `json:"etc_dir"`  // /etc/vaslid-agent
	DataDir    string `json:"data_dir"` // /var/lib/vaslid-agent
	BinDir     string `json:"bin_dir"`  // /usr/local/lib/vaslid/bin
	// DryRun renders files but does not touch services (tests / CI).
	DryRun bool `json:"dry_run,omitempty"`
	// SysRoot prefixes system paths (/etc/swanctl, /etc/ppp...) in tests.
	SysRoot string `json:"sys_root,omitempty"`
	// XrayReleaseBase overrides the Xray release download URL (tests).
	XrayReleaseBase string `json:"-"`
	// IMDSBase overrides the EC2 metadata URL (tests).
	IMDSBase string `json:"-"`
}

// DefaultConfig returns production paths.
func DefaultConfig() Config {
	return Config{ListenPort: 62050, EtcDir: "/etc/vaslid-agent", DataDir: "/var/lib/vaslid-agent", BinDir: "/usr/local/lib/vaslid/bin"}
}

// LoadConfig reads agent.json.
func LoadConfig(path string) (Config, error) {
	c := DefaultConfig()
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(b, &c)
	return c, err
}

type kick struct {
	until time.Time
}

// Agent is the node runtime.
type Agent struct {
	// udpBuffersRaised: this apply raised the UDP socket buffer defaults
	// (ensureUDPBuffers): the carriers restart once to get them.
	udpBuffersRaised bool
	udpBufWarned     map[string]bool // v1.8.0: limits the kernel refused (logged once)
	notEC2Until      atomic.Int64    // v1.8.0: no EC2 metadata service until then (unix seconds)
	Cfg              Config
	Runner           Runner
	Log              *slog.Logger
	journal          *Journal
	sampler          *telemetry.Sampler
	net              *Netfilter
	tun              *tunnelMgr
	bench            *benchState
	xm               *xrayMgr // v1.6.0 Xray version manager
	certs            *CertManager
	hy               *HysteriaClient

	mu         sync.Mutex
	state      *contract.NodeState
	applied    int64
	applyErr   string
	applyMs    map[string]int64 // duration of each step of the last Apply (ms)
	collectErr string           // last usage-journal failure (reported in status)
	// xrayConfigStale: the last apply could not write xray's config (disk
	// full); the running xray was changed live only, so it must not be
	// restarted from the file on disk.
	xrayConfigStale bool
	reshapeCh       chan struct{} // immediate reshape requests (loop)
	// strongSwan user secrets as loaded into charon (applyMu)
	swanLoaded   map[string]SwanSecret
	swanBaseHash string
	swanSynced   atomic.Bool
	// reshapePending: a reshape was skipped because an apply was running
	reshapePending atomic.Bool
	collectMu      sync.Mutex
	wgLive         map[string]*wgLiveState // per interface; used under applyMu
	xconn          *xrayConnTracker        // xray client connection -> user
	lastEff        *contract.NodeState     // effective state of the last apply (applyMu)
	lastRules      []string                // v1.8.0: the agent's policy rules after the last apply (mu)
	lastTables     []string                // ... and the tables they look up
	cutSeen        map[int64]time.Time     // cut users still seen transferring (mu)
	watchFull      atomic.Bool             // the lease watch re-decides its close set now
	kqForce        map[int64]bool          // kernel thresholds to move at the next watch read (a.mu)
	collectGen     atomic.Int64            // incremented by every collection
	// device leases (devicelease.go), under mu
	devLeases   map[int64]contract.DeviceLease
	devAt       time.Time
	devAdmitted map[int64]map[string]time.Time
	devCheckAt  time.Time
	// share: the shared speed cap check (sharewake.go), agent loop only
	share        shareWatch
	shareCheckAt time.Time
	// shareRate: per-user rates (bytes/s) of the last share check, under mu
	shareRate   map[int64]int64
	shareRateAt time.Time
	watch       leaseWatcher
	want        leaseWant // lease top-up requests (leasewant.go)
	services    map[string]*contract.ServiceStatus
	kickedUsers map[int64]kick  // device-limit kicks: user blocked on protocols that cannot drop one device
	kickedXray  map[string]kick // "uid|ip" blocked in xray routing
	kickedHy    map[string]kick // "uid|ip" refused by the hysteria auth hook
	hyClients   map[int64]map[string]hyClient
	lastSess    []contract.Session
	// xray live updates (API) vs full restarts, exposed for tests/diagnostics
	xrayLiveUpdates int
	xrayRestarts    int
	xrayVersion     string
	basePlan        *NetPlan // last plan without session-dependent shaping
	publicIP        string
	warnings        []string
	applyMu         sync.Mutex
	// IP pool (ippool.go), under mu
	pool         poolInfo
	poolShared   string
	poolObs      []contract.IPObservation
	poolWarn     []string
	pppPending   map[string]pppPendingEntry
	pppDialed    map[string]string // PPP tunnel address -> node address dialed (IP pool)
	l2tpSlots    map[string]int    // dedicated L2TP instances: local address -> slot
	guardCleared bool              // rollback guard chains removed (rollbackguard.go)
	fenceMu      sync.Mutex        // panel instance fencing (fence.go)

	hookToken string // PPP hooks' secret (HookHeaderFile)

	wg   *WGCollector
	kq   *KQuota // kernel quota (kquota.go)
	swan *SwanCollector
	ppp  *PPPCollector
	// Resolve looks up the panel host for the agent port guard (tests override).
	Resolve   func(ctx context.Context, host string) ([]string, error)
	panelSeen map[string]time.Time
	certSrc   certs.CertSource // served mTLS certificate (hot-swapped on rotation)
	held      map[int64]bool   // users blocked on this node by their byte lease
	preHeld   map[int64]int64  // held by the lease watch: uid -> collectGen at that time
	// softHeld: exhausted leases stalled by the kernel quota (packets
	// dropped, connections kept) while the panel is asked for more; taken
	// out (held) only after leaseSoftHold without a raise
	softHeld map[int64]time.Time
	rates    map[int64]int64 // bytes/s per user over the last collection
	lastColl time.Time
}

// New creates an agent.
func New(cfg Config, r Runner, log *slog.Logger) (*Agent, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	// the node's secret "untrusted" forwarded-header name (stable across
	// restarts: a new one would change xray's config and restart it)
	if b, err := os.ReadFile(filepath.Join(cfg.DataDir, "xff-header")); err == nil && len(strings.TrimSpace(string(b))) >= 16 {
		XrayUntrustedHeader = strings.TrimSpace(string(b))
	} else {
		os.WriteFile(filepath.Join(cfg.DataDir, "xff-header"), []byte(XrayUntrustedHeader+"\n"), 0o600)
	}
	j, err := OpenJournal(filepath.Join(cfg.DataDir, "usage.json"))
	if err != nil {
		return nil, err
	}
	secret := loadOrCreateSecret(filepath.Join(cfg.DataDir, "hysteria-stats.secret"))
	base := j.Baseline()
	a := &Agent{Cfg: cfg, Runner: r, Log: log, journal: j, sampler: telemetry.New(), Resolve: defaultResolve,
		net:      &Netfilter{Runner: r, TmpDir: cfg.DataDir},
		tun:      newTunnelMgr(),
		bench:    &benchState{},
		xm:       &xrayMgr{},
		certs:    &CertManager{Dir: filepath.Join(cfg.EtcDir, "certs"), CacheDir: filepath.Join(cfg.DataDir, "acme"), Log: log, Sync: cfg.DryRun},
		hy:       &HysteriaClient{HTTP: &http.Client{Timeout: 5 * time.Second}, Secret: secret},
		services: map[string]*contract.ServiceStatus{}, reshapeCh: make(chan struct{}, 1), kickedUsers: map[int64]kick{}, kickedXray: map[string]kick{}, kickedHy: map[string]kick{},
		hyClients: map[int64]map[string]hyClient{}, held: map[int64]bool{}, rates: map[int64]int64{}, wgLive: map[string]*wgLiveState{}, xconn: newXrayConnTracker(XrayAccessLog),
		kq:   &KQuota{Runner: r, TmpDir: cfg.DataDir},
		wg:   &WGCollector{Runner: r, Base: filterBase(base, "wg:")},
		swan: &SwanCollector{Runner: r, Base: filterBase(base, "swan:")},
		ppp:  &PPPCollector{Runner: r, LiveDir: cfg.sys(PPPLiveDir), DoneDir: cfg.sys(PPPDoneDir), SysNet: cfg.sys("/sys/class/net"), Base: filterBase(base, "ppp:")},
	}
	// Holds survive restarts: they follow from the persisted counters and
	// ceilings, so a restart can never release a user that used its lease.
	if _, cum, lim := j.CumSnapshot(); len(lim) > 0 {
		for uid, ceiling := range lim {
			if cum[uid] >= ceiling {
				a.held[uid] = true
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(cfg.DataDir, "state.json")); err == nil {
		var st contract.NodeState
		if json.Unmarshal(b, &st) == nil {
			normalizeState(&st)
			a.state = &st
		}
	}
	return a, nil
}

func (c Config) sys(p string) string { return filepath.Join(c.SysRoot, p) }

func filterBase(all map[string][2]int64, prefix string) map[string][2]int64 {
	out := map[string][2]int64{}
	for k, v := range all {
		if strings.HasPrefix(k, prefix) {
			out[strings.TrimPrefix(k, prefix)] = v
		}
	}
	return out
}

func loadOrCreateSecret(path string) string {
	if b, err := os.ReadFile(path); err == nil && len(b) > 10 {
		return strings.TrimSpace(string(b))
	}
	s := auth.RandomAlnum(32)
	os.WriteFile(path, []byte(s), 0o600)
	return s
}

// ---- apply ----

func (a *Agent) setService(name string, cores []int64, running bool, err error, ports []string) {
	st := &contract.ServiceStatus{Name: name, CoreIDs: cores, Running: running, Ports: ports}
	if err != nil {
		st.Error = err.Error()
	}
	a.mu.Lock() // Status() reads services concurrently (race found by CI)
	a.services[name] = st
	a.mu.Unlock()
}

func (a *Agent) systemctl(ctx context.Context, args ...string) error {
	if a.Cfg.DryRun {
		return nil
	}
	_, err := a.Runner.Run(ctx, "systemctl", args...)
	return err
}

// restartNeeded: a service that reads its config only at start must be
// restarted when the config changed, when it is not running, or when a config
// file is newer than the running instance — the last case heals an earlier
// apply that wrote the file but never restarted the service (interrupted,
// crashed, cancelled; found on rc.1: xl2tpd kept its install-time config and
// refused every L2TP user).
func (a *Agent) restartNeeded(ctx context.Context, unit string, changed bool, files ...string) bool {
	if changed || !a.active(ctx, unit) {
		return true
	}
	if a.Cfg.DryRun {
		return false
	}
	out, err := a.Runner.Run(ctx, "systemctl", "show", "-p", "ActiveEnterTimestamp", "--timestamp=unix", "--value", unit)
	if err != nil {
		return false
	}
	ts, err := strconv.ParseInt(strings.TrimPrefix(strings.TrimSpace(string(out)), "@"), 10, 64)
	if err != nil || ts <= 0 {
		return false
	}
	for _, f := range files {
		if fi, err := os.Stat(f); err == nil && fi.ModTime().Unix() > ts {
			a.Log.Info("config newer than the running service: restarting", "unit", unit, "file", f)
			return true
		}
	}
	return false
}

func (a *Agent) active(ctx context.Context, unit string) bool {
	if a.Cfg.DryRun {
		return true
	}
	out, err := a.Runner.Run(ctx, "systemctl", "is-active", unit)
	return err == nil && strings.TrimSpace(string(out)) == "active"
}

// normalizeState converts a state from any panel version into the form
// this agent works with: IPsec cores in lists (v1.2.0), no PPTP (removed
// in v1.2.0; a pptpd configured by an older agent is stopped by applyPPP).
func normalizeState(st *contract.NodeState) {
	if st == nil {
		return
	}
	st.StrongSwan.Normalize()
	if st.StrongSwan != nil && st.StrongSwan.Empty() {
		st.StrongSwan = nil
	}
	st.PPTP = nil
}

// Apply renders and activates a desired state. Every protocol is applied
// independently so one failing daemon does not block the others.
func (a *Agent) Apply(ctx context.Context, orig *contract.NodeState) error {
	normalizeState(orig)
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	return a.applyLocked(ctx, orig)
}

// reapply applies the current state again (after a hold, a kick or a kick
// expiry). It reads a.state only once it holds applyMu: callers used to copy
// the state first and could roll back a newer state the panel pushed while
// they waited for the lock (re-admitting a user it had just disabled).
func (a *Agent) reapply(ctx context.Context) error {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	if st == nil {
		return nil
	}
	return a.applyLocked(ctx, st)
}

// reapplyRouting (v1.8.0) is reapply that also installs the multi-NIC
// rules and tables again (removed outside the agent; the plan is unchanged).
func (a *Agent) reapplyRouting(ctx context.Context) error {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	a.net.ForgetRouting()
	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	if st == nil {
		return nil
	}
	return a.applyLocked(ctx, st)
}

// applyLocked is Apply with applyMu held.
func (a *Agent) applyLocked(ctx context.Context, orig *contract.NodeState) error {
	normalizeState(orig)
	st := a.effectiveState(orig) // byte-lease holds and shared speed shares
	a.mu.Lock()
	blockedUsers := map[int64]bool{}
	for uid, k := range a.kickedUsers {
		if time.Now().Before(k.until) {
			blockedUsers[uid] = true
		} else {
			delete(a.kickedUsers, uid)
		}
	}
	xrayBlocks := []string{}
	for key, k := range a.kickedXray {
		if time.Now().Before(k.until) {
			xrayBlocks = append(xrayBlocks, key)
		} else {
			delete(a.kickedXray, key)
		}
	}
	a.mu.Unlock()
	sort.Strings(xrayBlocks)

	var errs []string
	plan := NetPlan{MainIface: DetectMainIface(ctx, a.Runner), XrayShape: map[int64]int{}, VIPShape: map[string]int{}, WGShape: map[string]map[string]int{}, PPPShape: map[string]int{},
		AgentPort: a.Cfg.ListenPort, AgentAllow: a.panelSources(ctx)}
	// IP pool first: xray renders its owners' egress outbounds from it
	a.applyPool(ctx, st, &plan)
	timings := map[string]int64{}
	t0 := time.Now()
	note := func(svc string, err error) {
		timings[svc] = time.Since(t0).Milliseconds()
		t0 = time.Now()
		if err != nil {
			errs = append(errs, svc+": "+err.Error())
			a.Log.Error("apply failed", "service", svc, "err", err)
		}
	}
	a.mu.Lock()
	a.services = map[string]*contract.ServiceStatus{}
	a.mu.Unlock()

	note("xray", a.applyXray(ctx, st, xrayBlocks, &plan))
	note("wireguard", a.applyWireGuard(ctx, st, blockedUsers, &plan))
	note("hysteria2", a.applyHysteria(ctx, st, blockedUsers, &plan))
	note("strongswan", a.applyStrongSwan(ctx, st, blockedUsers, &plan))
	note("ppp", a.applyPPP(ctx, st, blockedUsers, &plan))
	note("tunnels", a.applyTunnels(ctx, st, &plan))
	a.writeGuard(ctx, plan, poolLocals(st))
	a.mu.Lock()
	a.basePlan = plan.clone()
	a.mu.Unlock()
	a.shapeDynamic(st, &plan)
	t0 = time.Now()
	if !a.Cfg.DryRun {
		note("netfilter", a.net.Apply(ctx, plan))
		note("kquota", a.kqSync(ctx, orig))
	}
	b, _ := json.Marshal(orig)
	writeFileAtomic(filepath.Join(a.Cfg.DataDir, "state.json"), b, 0o600)
	total := int64(0)
	for _, v := range timings {
		total += v
	}
	if total > 3000 {
		a.Log.Warn("slow apply", "ms", total, "steps", timings)
	}
	a.mu.Lock()
	a.state = orig
	a.applied = st.Revision
	a.applyErr = strings.Join(errs, "\n")
	a.applyMs = timings
	a.mu.Unlock()
	// users this state no longer serves: end their IKEv2/PPP/Hysteria2
	// sessions now (xray was handled in applyXray)
	gone := a.usersGone(a.lastEff, st)
	if len(gone) > 0 {
		a.endSessions(ctx, a.lastEff, gone)
	}
	a.endScoped(ctx, a.lastEff, st, gone)
	a.lastEff = st
	if !a.Cfg.DryRun {
		a.recordRouting(ctx) // v1.8.0: the heal loop restores them if networkd removes them
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// shapeDynamic adds limits for sessions whose addresses are only known at runtime.
func (a *Agent) shapeDynamic(st *contract.NodeState, plan *NetPlan) {
	poolOn := a.poolActive()
	if len(st.SpeedLimits) == 0 && !poolOn {
		return
	}
	var sas []IKESA
	if st.StrongSwan != nil {
		if l, err := a.swan.ListSAs(context.Background()); err == nil {
			sas = l
		}
	}
	if poolOn {
		a.poolDynamic(context.Background(), sas, plan)
	}
	if len(st.SpeedLimits) == 0 {
		return
	}
	// Xray users are shaped here too, not only in Apply: a shared-speed share
	// from the panel (SetPolicy → reshape) must change their rate at once.
	// Regression (real 2 nodes): the share went 2 → 38 Mbit/s on the panel
	// while the node kept shaping at 2–3, so demand never showed and the
	// panel lowered the share again.
	if st.Xray != nil {
		plan.XrayShape = make(map[int64]int, len(st.SpeedLimits))
		for uid, mbps := range st.SpeedLimits {
			plan.XrayShape[uid] = mbps
		}
	}
	// owners: one class / upload bucket per user on the node (Z-06)
	plan.WGUser, plan.PPPUser, plan.VIPUser = map[string]int64{}, map[string]int64{}, map[string]int64{}
	for _, w := range st.WireGuard {
		ips := map[string]int{}
		for _, p := range w.Peers {
			if m := st.SpeedLimits[p.UserID]; m > 0 {
				ip := strings.TrimSuffix(p.AllowedIP, "/32")
				ips[ip] = m
				plan.WGUser[ip] = p.UserID
			}
		}
		plan.WGShape[WGIface(w.CoreID)] = ips
	}
	for _, s := range a.ppp.Live() {
		if uid, ok := contract.ParseUserEmail(s.User); ok && st.SpeedLimits[uid] > 0 {
			plan.PPPShape[s.Iface] = st.SpeedLimits[uid]
			plan.PPPUser[s.Iface] = uid
		}
	}
	plan.HyShape = a.hyShape(st.SpeedLimits)
	for _, sa := range sas {
		if uid, ok := contract.ParseUserEmail(sa.Identity); ok && sa.VirtualIP != "" && st.SpeedLimits[uid] > 0 {
			plan.VIPShape[sa.VirtualIP] = st.SpeedLimits[uid]
			plan.VIPUser[sa.VirtualIP] = uid
		}
	}
}

func (a *Agent) poolActive() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pool.active
}

// reshapeForce applies the dynamic plan now, waiting briefly for a running
// apply (PPP admission must map the session's address before its interface
// comes up; until then the strict pool drops it anyway).
func (a *Agent) reshapeForce(ctx context.Context) {
	deadline := time.Now().Add(1500 * time.Millisecond)
	for !a.applyMu.TryLock() {
		if time.Now().After(deadline) {
			a.reshapePending.Store(true)
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	a.applyMu.Unlock()
	a.reshape(ctx)
}

func (a *Agent) applyXray(ctx context.Context, st *contract.NodeState, blocks []string, plan *NetPlan) error {
	rt := &XrayRuntime{Bin: a.xrayBin(), Dir: filepath.Join(a.Cfg.EtcDir, "xray"), Runner: a.Runner}
	if st.Xray == nil || len(st.Xray.Inbounds) == 0 {
		os.Remove(rt.ConfigPath())
		os.Remove(a.xrayAppliedPath())
		a.systemctl(ctx, "disable", "--now", "vaslid-xray")
		return nil
	}
	ensureXrayAccessDir(a.Cfg.sys)
	spec := a.withSSPlaceholder(st.Xray)
	spec.Egress = a.poolXrayEgress()
	spec.InboundEgress = a.poolInboundEgress(spec.Inbounds)
	spec.SharedSource = a.poolSharedSrc()
	spec.Inbounds = sharedOnMain(spec.Inbounds, spec.SharedSource)
	// IP pool: an owner whose dedicated IP is not usable here (address
	// missing, the main address, inactive) gets no egress at all, also
	// before the panel reacts to the status (fail-closed; security review:
	// such an owner left through the shared address until then)
	if bl := a.poolBlockedUsers(); len(bl) > 0 {
		var pre []json.RawMessage
		for _, uid := range bl {
			if emails := XrayUserEmails(&spec, uid); len(emails) > 0 {
				r, _ := json.Marshal(map[string]any{"type": "field", "ruleTag": "poolblock-" + strconv.FormatInt(uid, 10), "user": emails, "outboundTag": "block"})
				pre = append(pre, r)
			}
		}
		spec.Rules = append(pre, spec.Rules...)
	}
	// Device-limit kicks: block that user+source IP at the top of routing.
	// They are written to the config (survive restarts) and applied live.
	kicks := map[string]json.RawMessage{}
	kickRules := []json.RawMessage{}
	for _, k := range blocks {
		uidS, ip, _ := strings.Cut(k, "|")
		uid, _ := strconv.ParseInt(uidS, 10, 64)
		tag := XrayKickTag(uid, ip)
		// an address beyond the limit: the user's own credential from it
		// (a device credential behind the same address is another device:
		// v1.5.0, found with an external device and the main link on one host)
		rule := map[string]any{"type": "field", "ruleTag": tag, "user": xrayOwnEmails(&spec, uid), "source": []string{ip}, "outboundTag": "block"}
		if d, isDev := strings.CutPrefix(ip, "dev:"); isDev {
			// an app device credential beyond the limit (W-16): only its
			// own emails, from any address
			did, _ := strconv.ParseInt(d, 10, 64)
			emails := xrayDeviceEmails(&spec, did)
			if len(emails) == 0 {
				continue
			}
			rule = map[string]any{"type": "field", "ruleTag": tag, "user": emails, "outboundTag": "block"}
		}
		r, _ := json.Marshal(rule)
		kicks[tag] = r
		kickRules = append(kickRules, r)
	}
	withKicks := spec
	withKicks.Rules = append(append([]json.RawMessage{}, kickRules...), spec.Rules...)
	var certErr []string
	certFor := func(ib contract.XrayInbound) (string, string) {
		c, k, err := a.certs.Ensure(ctx, ib.TLS)
		if err != nil && !slices.Contains(certErr, ib.Tag+": "+err.Error()) { // called for the config and the skeleton
			certErr = append(certErr, ib.Tag+": "+err.Error())
		}
		return c, k
	}
	marks := a.xrayMarks(st)
	cfg, err := RenderXray(&withKicks, marks, certFor)
	if err != nil {
		a.setService("xray", nil, false, err, nil)
		return err
	}
	// The skeleton excludes the shaped (speed-limited) outbounds: adding or
	// removing a user's speed limit is applied live (ado/adrules/rmo) instead
	// of restarting xray and dropping every user's sessions.
	skeleton, err := XraySkeleton(&spec, nil, certFor)
	shaped := shapedIDs(marks)
	userOut := XrayLiveOutbounds(cfg)
	if err != nil {
		return err
	}
	ports := []string{}
	cores := []int64{}
	for _, ib := range spec.Inbounds {
		ports = append(ports, strconv.Itoa(ib.Port)+"/tcp")
		if ib.Protocol == "shadowsocks" {
			ports = append(ports, strconv.Itoa(ib.Port)+"/udp")
		}
		cores = append(cores, ib.CoreID)
	}
	plan.Ports = append(plan.Ports, ports...)
	// xray picks the config format from the file extension, so the candidate
	// file must end in .json (".json.new" fails with "Failed to get format").
	tmp := filepath.Join(rt.Dir, "config.next.json")
	if _, err := writeFileAtomic(tmp, cfg, 0o600); err != nil {
		// cannot write (disk full): still take removed/held users out of the
		// running xray through the API, then report the write error. The
		// config on disk is now stale: a restart would bring the users back.
		a.mu.Lock()
		a.xrayConfigStale = true
		a.mu.Unlock()
		if a.active(ctx, "vaslid-xray") {
			if lerr := a.xrayRemoveLive(ctx, rt, a.loadXrayApplied(), &spec, certFor); lerr != nil {
				a.Log.Warn("live removal without a config write failed", "err", lerr)
			}
		}
		return err
	}
	if !a.Cfg.DryRun {
		if _, err := a.Runner.Run(ctx, rt.Bin, "run", "-test", "-c", tmp); err != nil {
			os.Remove(tmp)
			a.setService("xray", cores, a.active(ctx, "vaslid-xray"), err, ports)
			return fmt.Errorf("config test failed: %w", err)
		}
	}
	old, _ := os.ReadFile(rt.ConfigPath())
	if err := os.Rename(tmp, rt.ConfigPath()); err != nil {
		return err
	}
	a.mu.Lock()
	a.xrayConfigStale = false
	a.mu.Unlock()
	prev := a.loadXrayApplied()
	var runErr error
	switch {
	case string(old) == string(cfg) && a.active(ctx, "vaslid-xray"):
		// nothing changed
	case prev != nil && prev.Skeleton == skeleton && a.active(ctx, "vaslid-xray"):
		// Only users and/or kick rules changed: apply them through the API so
		// established sessions of every other user stay up (known gap 4).
		// users leaving xray (deleted, disabled, expired, held): removing
		// them from the inbound does not end their open connections, so
		// read their live source IPs first and close those sockets after
		gone := xrayUsersGone(&prev.Spec, &spec)
		scoped := xrayInboundsLeft(&prev.Spec, &spec)
		devGone, devEmails := xrayDevicesGone(&prev.Spec, &spec)
		a.xconn.read() // connections accepted since the last read
		live := a.xrayLiveIPs(ctx, &contract.NodeState{Xray: &prev.Spec}, gone)
		devLive := a.xrayEmailsLiveIPs(ctx, devEmails)
		rulesChanged := xrayRules(old) != xrayRules(cfg)
		if err := a.xrayLive(ctx, rt, prev, &spec, kicks, userOut, rulesChanged, cfg, certFor); err != nil {
			a.Log.Warn("xray live update failed, restarting", "err", err)
			runErr = a.systemctl(ctx, "restart", "vaslid-xray")
		} else {
			a.mu.Lock()
			a.xrayLiveUpdates++
			a.mu.Unlock()
			a.killXrayUsers(ctx, &prev.Spec, gone, "", live)
			a.killXrayScoped(ctx, &prev.Spec, scoped)
			a.killXrayDevices(ctx, &prev.Spec, devGone, devLive)
		}
	default:
		a.systemctl(ctx, "enable", "vaslid-xray")
		runErr = a.systemctl(ctx, "restart", "vaslid-xray")
		a.mu.Lock()
		a.xrayRestarts++
		a.mu.Unlock()
	}
	if runErr == nil {
		a.saveXrayApplied(&xrayApplied{Skeleton: skeleton, Spec: spec, Kicks: kicks, Shaped: shaped, UserOut: userOut})
	} else {
		os.Remove(a.xrayAppliedPath())
	}
	svcErr := runErr
	if len(certErr) > 0 && runErr == nil {
		// reported on the xray cores, not as a failed apply (xray runs
		// with a temporary self-signed certificate for those inbounds)
		svcErr = errors.New("certificate: " + strings.Join(certErr, "; "))
	}
	a.setService("xray", cores, a.active(ctx, "vaslid-xray"), svcErr, ports)
	if out, err := a.Runner.Run(ctx, rt.Bin, "version"); err == nil {
		f := strings.Fields(string(out))
		if len(f) > 1 {
			a.mu.Lock()
			a.xrayVersion = f[1]
			a.mu.Unlock()
		}
	}
	return runErr
}

func (a *Agent) applyWireGuard(ctx context.Context, st *contract.NodeState, blocked map[int64]bool, plan *NetPlan) error {
	dir := a.Cfg.sys("/etc/wireguard")
	want := map[string]bool{}
	var errs []string
	for _, w := range st.WireGuard {
		iface := WGIface(w.CoreID)
		want[iface] = true
		bk := map[string]bool{}
		kickedDev := a.kickedDeviceIDs()
		for _, p := range w.Peers {
			if blocked[p.UserID] || (p.Device > 0 && kickedDev[p.Device]) {
				bk[p.PublicKey] = true
			}
		}
		path := filepath.Join(dir, iface+".conf")
		changed, err := writeFileAtomic(path, []byte(RenderWireGuard(w, bk)), 0o600)
		if (err != nil || changed) && !a.Cfg.DryRun && a.active(ctx, "wg-quick@"+iface) {
			// peers about to leave the running interface: their bytes since
			// the last collection (counters are gone once removed)
			keep := map[string]bool{}
			for _, p := range w.Peers {
				if !bk[p.PublicKey] {
					keep[p.PublicKey] = true
				}
			}
			a.wg.Capture(ctx, iface, w.Peers, keep)
		}
		if err != nil {
			// cannot write (disk full): remove unwanted peers live so held and
			// cut-off users still leave the interface
			a.wgRemoveLive(ctx, iface, w, bk)
			delete(a.wgLive, iface) // live peers no longer match the last apply
			errs = append(errs, err.Error())
			continue
		}
		plan.Pools = append(plan.Pools, networkOf(w.Address))
		plan.Ports = append(plan.Ports, strconv.Itoa(w.Port)+"/udp")
		unit := "wg-quick@" + iface
		var aerr error
		if !a.active(ctx, unit) {
			a.systemctl(ctx, "enable", unit)
			aerr = a.systemctl(ctx, "restart", unit)
		} else if changed && !a.Cfg.DryRun {
			// Live peer update without dropping established tunnels: only the
			// peer difference when the interface itself is unchanged (one
			// `wg set`), otherwise the whole file (`wg-quick strip` +
			// `wg syncconf`). Real load test (rc.14, 5000 users): the full
			// path took ~4-5 s on every apply, even for one changed user, and
			// held up leases and revocations.
			if !a.wgSyncPeers(ctx, iface, w, bk) {
				stripped, err := a.Runner.Run(ctx, "wg-quick", "strip", iface)
				if err == nil {
					tmp := filepath.Join(a.Cfg.DataDir, iface+".strip")
					os.WriteFile(tmp, stripped, 0o600)
					_, aerr = a.Runner.Run(ctx, "wg", "syncconf", iface, tmp)
					os.Remove(tmp)
				} else {
					aerr = err
				}
			}
		}
		if aerr == nil && !a.Cfg.DryRun {
			a.wgLive[iface] = wgLiveOf(w, bk)
		} else {
			delete(a.wgLive, iface) // unknown: the next change takes the full path
		}
		if aerr != nil {
			errs = append(errs, iface+": "+aerr.Error())
		}
		a.setService(unit, []int64{w.CoreID}, a.active(ctx, unit), aerr, []string{strconv.Itoa(w.Port) + "/udp"})
	}
	files, _ := filepath.Glob(filepath.Join(dir, "vsl*.conf"))
	for _, f := range files {
		iface := strings.TrimSuffix(filepath.Base(f), ".conf")
		if !want[iface] {
			delete(a.wgLive, iface)
			a.systemctl(ctx, "disable", "--now", "wg-quick@"+iface)
			os.Remove(f)
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// wgLiveState is what the agent last applied to a running WireGuard
// interface: its interface section and peer -> allowed IP.
type wgLiveState struct {
	base  string
	peers map[string]string
}

func wgLiveOf(w contract.WireGuardSpec, blocked map[string]bool) *wgLiveState {
	st := &wgLiveState{base: fmt.Sprintf("%s|%d|%d|%s", w.Address, w.Port, w.MTU, w.PrivateKey), peers: map[string]string{}}
	for _, p := range w.Peers {
		if !blocked[p.PublicKey] {
			st.peers[p.PublicKey] = p.AllowedIP
		}
	}
	return st
}

// wgPeerBatch bounds the peers per `wg set` call (command line length).
const wgPeerBatch = 500

// wgSyncPeers applies only the peer difference to a running interface
// whose interface section is unchanged since the agent's last apply. It
// reports false when the full path is needed (no known live state, the
// interface changed, or a `wg set` failed).
func (a *Agent) wgSyncPeers(ctx context.Context, iface string, w contract.WireGuardSpec, blocked map[string]bool) bool {
	live := a.wgLive[iface]
	next := wgLiveOf(w, blocked)
	if live == nil || live.base != next.base {
		return false
	}
	var ops [][]string
	for k := range live.peers {
		if _, ok := next.peers[k]; !ok {
			ops = append(ops, []string{"peer", k, "remove"})
		}
	}
	for k, ip := range next.peers {
		if live.peers[k] != ip {
			ops = append(ops, []string{"peer", k, "allowed-ips", ip})
		}
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i][1] < ops[j][1] })
	for len(ops) > 0 {
		n := min(len(ops), wgPeerBatch)
		args := []string{"set", iface}
		for _, op := range ops[:n] {
			args = append(args, op...)
		}
		if _, err := a.Runner.Run(ctx, "wg", args...); err != nil {
			a.Log.Warn("wireguard peer update failed; applying the whole config", "iface", iface, "err", err)
			return false
		}
		ops = ops[n:]
	}
	return true
}

func networkOf(cidr string) string {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return cidr
	}
	return n.String()
}

func (a *Agent) applyHysteria(ctx context.Context, st *contract.NodeState, blocked map[int64]bool, plan *NetPlan) error {
	dir := filepath.Join(a.Cfg.EtcDir, "hysteria")
	want := map[string]bool{}
	var errs []string
	boundPorts := map[int]bool{}
	for _, h := range st.Hysteria2 {
		if h.Listen != "" {
			boundPorts[h.Port] = true
		}
	}
	for _, h := range st.Hysteria2 {
		name := strconv.FormatInt(h.CoreID, 10)
		want[name] = true
		if h.Listen == "" && boundPorts[h.Port] {
			// the port is also used by a core bound to a dedicated IP: the
			// shared core takes the node's main address only (sharedOnMain)
			h.Listen = a.poolSharedSrc()
		}
		cert, key, certErr := a.certs.Ensure(ctx, &h.TLS)
		if cert == "" {
			errs = append(errs, certErr.Error())
			continue
		}
		// a certificate problem (being obtained, ACME failed: a temporary
		// self-signed one is served) is reported on the core, not as a
		// failed apply: the core still runs with its current users
		// The certificate digest is part of the file, so a renewed (ACME)
		// certificate restarts hysteria, which loads certificates only at start.
		h.SendFrom = a.poolSharedSrc()
		conf := RenderHysteria(h, cert, key, a.hy.Secret, ownAddrs()...) + "# certificate sha256: " + fileDigest(cert) + "\n"
		changed, err := writeFileAtomic(filepath.Join(dir, name+".yaml"), []byte(conf), 0o600)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		plan.Ports = append(plan.Ports, strconv.Itoa(h.Port)+"/udp")
		unit := "vaslid-hysteria@" + name
		var aerr error
		if a.restartNeeded(ctx, unit, changed, filepath.Join(dir, name+".yaml")) {
			a.systemctl(ctx, "enable", unit)
			aerr = a.systemctl(ctx, "restart", unit)
		}
		if aerr != nil {
			errs = append(errs, unit+": "+aerr.Error())
		}
		svcErr := aerr
		if svcErr == nil && certErr != nil {
			svcErr = errors.New("certificate: " + certErr.Error())
		}
		a.setService(unit, []int64{h.CoreID}, a.active(ctx, unit), svcErr, []string{strconv.Itoa(h.Port) + "/udp"})
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".yaml")
		if !want[name] {
			a.systemctl(ctx, "disable", "--now", "vaslid-hysteria@"+name)
			os.Remove(f)
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (a *Agent) applyStrongSwan(ctx context.Context, st *contract.NodeState, blocked map[int64]bool, plan *NetPlan) error {
	confPath := a.Cfg.sys("/etc/swanctl/conf.d/vaslid.conf")
	ss := st.StrongSwan
	if ss.Empty() {
		if _, err := os.Stat(confPath); err == nil {
			os.Remove(confPath)
			if !a.Cfg.DryRun {
				a.Runner.Run(ctx, "swanctl", "--load-all", "--clear")
			}
		}
		a.cleanIKEv2Certs(nil)
		return nil
	}
	ss.TunnelIfIDs = tunIPsecClientIfIDs(st.Tunnels)
	certPart := ""
	keep := map[string]bool{}
	for _, k := range sortedIKEv2(ss.IKEv2Cores) {
		if k.Mode != "cert" {
			continue
		}
		certPEM, keyPEM := k.CertPEM, k.KeyPEM
		if k.ACMEDomain != "" {
			// a Let's Encrypt certificate for the core's own domain, once
			// issued (until then the inline one, usually self-signed)
			if c, key, ok := a.acmeCertFor(ctx, k.ACMEDomain, k.Local); ok {
				certPEM, keyPEM = c, key
			}
		}
		f := IKEv2CertFile(k.CoreID)
		keep[f] = true
		// leaf in x509/, intermediates in x509ca/: charon sends the
		// issuer chain it can build (iOS does not fetch intermediates)
		leaf, chain := splitPEMChain(certPEM)
		if leaf == "" {
			leaf = certPEM
		}
		for i, c := range chain {
			cf := strings.TrimSuffix(f, ".pem") + "-ca" + strconv.Itoa(i) + ".pem"
			keep[cf] = true
			if _, err := writeFileAtomic(a.Cfg.sys("/etc/swanctl/x509ca/"+cf), []byte(c), 0o644); err != nil {
				return err
			}
		}
		if _, err := writeFileAtomic(a.Cfg.sys("/etc/swanctl/x509/"+f), []byte(leaf), 0o644); err != nil {
			return err
		}
		if _, err := writeFileAtomic(a.Cfg.sys("/etc/swanctl/private/"+f), []byte(keyPEM), 0o600); err != nil {
			return err
		}
		certPart += certPEM + keyPEM // a new certificate needs a full load too
	}
	a.cleanIKEv2Certs(keep)
	if bad := IKEv1PSKConflicts(ss); len(bad) > 0 {
		a.mu.Lock()
		a.poolWarn = append(a.poolWarn, "IPsec: XAuth and L2TP cores on "+strings.Join(bad, ", ")+" have different PSKs; IKEv1 can use only one PSK per address (the first core's is used)")
		a.mu.Unlock()
	}
	mainOnly := a.poolSharedSrc()
	// User secrets are synced into charon incrementally (VICI): a full
	// `swanctl --load-all` with thousands of users took ~15 s on a real node
	// and ran on every apply, blocking the agent. A full load runs only when
	// the non-user part (connections, pools, PSKs) changed, after an agent
	// start, or after a charon restart.
	want := swanUserSecretsOf(ss, blocked)
	baseSS := ss.Clone()
	for i := range baseSS.IKEv2Cores {
		baseSS.IKEv2Cores[i].Users = nil
	}
	for i := range baseSS.XAuthCores {
		baseSS.XAuthCores[i].Users = nil
	}
	for i := range baseSS.L2TPCores {
		baseSS.L2TPCores[i].Users = nil
	}
	baseSum := sha256.Sum256([]byte(RenderSwanctl(baseSS, blocked, mainOnly) + certPart))
	baseHash := hex.EncodeToString(baseSum[:])
	if _, err := writeFileAtomic(confPath, []byte(RenderSwanctl(ss, blocked, mainOnly)), 0o600); err != nil {
		// cannot rewrite the credentials (disk full): sync charon's memory
		// directly (no file needed) and remove whatever may not log in
		if a.swanSynced.Load() && !a.Cfg.DryRun {
			if serr := a.swan.SyncShared(a.swanLoaded, want); serr == nil {
				a.swanLoaded = want
			}
		}
		a.swanFailClosed(ctx, st)
		return err
	}
	cores := []int64{}
	for _, k := range ss.IKEv2Cores {
		cores = append(cores, k.CoreID)
	}
	if len(ss.IKEv2Cores) > 0 {
		plan.Pools = append(plan.Pools, ss.IKEv2Cores[0].Pool)
	}
	for _, x := range ss.XAuthCores {
		cores = append(cores, x.CoreID)
	}
	if len(ss.XAuthCores) > 0 {
		plan.Pools = append(plan.Pools, ss.XAuthCores[0].Pool)
	}
	for _, l := range ss.L2TPCores {
		cores = append(cores, l.CoreID)
	}
	sort.Slice(cores, func(i, j int) bool { return cores[i] < cores[j] })
	plan.Ports = append(plan.Ports, "500/udp", "4500/udp")
	var err error
	if !a.active(ctx, "strongswan") {
		a.systemctl(ctx, "enable", "strongswan")
		err = a.systemctl(ctx, "restart", "strongswan")
		time.Sleep(time.Second)
		a.swanSynced.Store(false)
	}
	if err == nil && !a.Cfg.DryRun {
		if !a.swanSynced.Load() || baseHash != a.swanBaseHash {
			if _, err = a.Runner.Run(ctx, "swanctl", "--load-all", "--clear"); err == nil {
				a.swanLoaded, a.swanBaseHash = want, baseHash
				a.swanSynced.Store(true)
			}
		} else if err = a.swan.SyncShared(a.swanLoaded, want); err == nil {
			a.swanLoaded = want
		} else {
			a.swanSynced.Store(false) // next apply loads everything
		}
	}
	a.swanFailClosed(ctx, st) // also after a load that read a stale file
	a.setService("strongswan", cores, a.active(ctx, "strongswan"), err, []string{"500/udp", "4500/udp"})
	return err
}

// cleanIKEv2Certs removes certificate files of IKEv2 cores no longer on
// the node (keep nil: all), including the pre-v1.2.0 single file.
func (a *Agent) cleanIKEv2Certs(keep map[string]bool) {
	for _, dir := range []string{"/etc/swanctl/x509", "/etc/swanctl/private", "/etc/swanctl/x509ca"} {
		files, _ := filepath.Glob(a.Cfg.sys(dir + "/vaslid-ikev2*.pem"))
		for _, f := range files {
			if !keep[filepath.Base(f)] {
				os.Remove(f)
			}
		}
	}
}

// swanFailClosed removes from charon's memory (VICI, no file involved) the
// EAP and XAuth secret of every user that may not log in now: held by its
// byte lease, kicked, or no longer in the desired state at all (disabled,
// expired, deleted). With a writable disk those secrets are not in the file
// anyway; when it cannot be rewritten (disk full) or charon reloaded a stale
// one, this keeps them out — fail-closed. EAP and XAuth secrets are the same
// type in charon, so both are removed (real node: removing only the EAP
// secret still let the user log in with the identical XAuth one).
//
// want is the effective state being applied (held users already removed);
// nil means the current one. It must be the new state during an apply: the
// agent's own state is updated only after the apply, and comparing with the
// old one would unload users added by this very apply.
func (a *Agent) swanFailClosed(ctx context.Context, want *contract.NodeState) {
	if a.Cfg.DryRun {
		return
	}
	a.mu.Lock()
	orig := want
	if orig == nil {
		orig = a.state
	}
	blocked := map[int64]bool{}
	for uid := range a.held {
		blocked[uid] = true
	}
	for uid, k := range a.kickedUsers {
		if time.Now().Before(k.until) {
			blocked[uid] = true
		}
	}
	a.mu.Unlock()
	allowed := map[string]bool{}
	if orig != nil && orig.StrongSwan != nil {
		for id := range swanUserSecretsOf(orig.StrongSwan, blocked) {
			allowed[id] = true
		}
	}
	loaded, err := a.swan.SharedIDs()
	if err != nil {
		return // charon not running: nothing loaded
	}
	var drop []string
	for _, id := range loaded {
		if (strings.HasPrefix(id, "eap-u") || strings.HasPrefix(id, "xauth-u")) && !allowed[id] {
			drop = append(drop, id)
		}
	}
	if len(drop) == 0 {
		return
	}
	sort.Strings(drop)
	if err := a.swan.UnloadShared(drop); err != nil {
		a.Log.Warn("unload secrets of users that may not log in", "err", err)
	} else {
		a.Log.Info("secrets of users that may not log in removed from charon", "ids", drop)
	}
}

// swanCoreAllows: may uid have a session on this vaslid connection? The
// EAP/XAuth secrets are per user and shared by every connection, so the
// core a session landed on is checked here (connections without a core id
// are pre-v1.2.0 names: no per-core check).
func (a *Agent) swanCoreAllows(conn string, uid int64) bool {
	core := SwanConnCore(conn)
	if core == 0 {
		return true
	}
	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	if st == nil || st.StrongSwan == nil {
		return false
	}
	us, ok := swanCoreUsers(st.StrongSwan)[core]
	return ok && us[uid]
}

// swanTerminateHeld ends, on the up event, the IKE SAs of held users and of
// devices beyond the user's device limit.
func (a *Agent) swanTerminateHeld(ctx context.Context, sas []IKESA) {
	for _, sa := range sas {
		uid, ok := contract.ParseUserEmail(sa.Identity)
		if !ok {
			continue
		}
		why := ""
		switch {
		case !a.swanCoreAllows(sa.Conn, uid):
			why = "not authorized on this core"
		case a.isHeld(uid):
			why = "held by its byte lease"
		case !a.deviceAdmit(uid, swanDeviceIdentity(sa)):
			why = "device limit"
		default:
			continue
		}
		a.Log.Info("IPsec session refused: terminating", "user", uid, "ike", sa.ID, "reason", why)
		a.Runner.Run(ctx, "swanctl", "--terminate", "--ike-id", strconv.Itoa(sa.ID), "--force")
	}
}

func (a *Agent) applyPPP(ctx context.Context, st *contract.NodeState, blocked map[int64]bool, plan *NetPlan) error {
	var errs []string
	cores := l2tpCores(st)
	if _, err := writeFileAtomic(a.Cfg.sys("/etc/ppp/chap-secrets"), []byte(RenderChapSecrets(cores, blocked)), 0o600); err != nil {
		return err
	}
	if err := a.ensureHookToken(); err != nil {
		return fmt.Errorf("ppp hook secret: %w", err)
	}
	writeFileAtomic(a.Cfg.sys("/etc/ppp/ip-pre-up.d/vaslid"), []byte(pppIPPreUp), 0o755)
	writeFileAtomic(a.Cfg.sys("/etc/ppp/ip-up.d/vaslid"), []byte(pppIPUp), 0o755)
	writeFileAtomic(a.Cfg.sys("/etc/ppp/ip-down.d/vaslid"), []byte(pppIPDown), 0o755)
	main := a.poolSharedSrc()
	if len(cores) > 0 {
		shared, bound := splitL2TP(cores, main)
		var slots map[string]int
		var instSpec func(local string) *contract.L2TPSpec
		if len(bound) == 0 {
			// pre-v1.2.0 model: one L2TP core, one daemon per pool address
			// in service with the same users (owners dial their own IP)
			slots = a.l2tpWantSlots(ctx)
			instSpec = func(string) *contract.L2TPSpec { return shared }
		} else {
			locals := make([]string, 0, len(bound))
			for l := range bound {
				locals = append(locals, l)
			}
			slots = a.l2tpSlotsFor(locals)
			instSpec = func(l string) *contract.L2TPSpec { return bound[l] }
		}
		plan.Pools = append(plan.Pools, "10.71.0.0/16") // shared /22 + per-address slots
		plan.Ports = append(plan.Ports, "1701/udp")
		plan.L2TP = true
		var err error
		if !a.Cfg.DryRun {
			if _, merr := a.Runner.Run(ctx, "modprobe", "l2tp_ppp"); merr != nil && ctx.Err() != nil {
				err = ctx.Err() // not a missing module
			} else if merr != nil && !moduleLoaded("l2tp_ppp") {
				// v1.8.0: a module already loaded (or built in) counts, even when
				// modprobe cannot see it (a container, a kernel without its
				// /lib/modules tree)
				err = errors.New("kernel module l2tp_ppp is missing: run `apt-get install linux-modules-extra-$(uname -r)` on the node (or re-run the node installer)")
			}
		}
		svcCores := []int64{}
		for _, c := range cores {
			svcCores = append(svcCores, c.CoreID)
		}
		if shared != nil {
			listen := ""
			if len(slots) > 0 {
				listen = main // the main address: per-address instances own theirs
			}
			conf, opts := RenderXL2TPD(shared, listen)
			c1, _ := writeFileAtomic(a.Cfg.sys("/etc/xl2tpd/xl2tpd.conf"), []byte(conf), 0o644)
			c2, _ := writeFileAtomic(a.Cfg.sys("/etc/ppp/options.xl2tpd"), []byte(opts), 0o644)
			if err == nil && a.restartNeeded(ctx, "xl2tpd", c1 || c2, a.Cfg.sys("/etc/xl2tpd/xl2tpd.conf"), a.Cfg.sys("/etc/ppp/options.xl2tpd")) {
				a.systemctl(ctx, "enable", "xl2tpd")
				err = a.systemctl(ctx, "restart", "xl2tpd")
			}
		} else if a.active(ctx, "xl2tpd") && !a.Cfg.DryRun {
			a.systemctl(ctx, "disable", "--now", "xl2tpd")
		}
		if err != nil {
			errs = append(errs, "xl2tpd: "+err.Error())
		}
		// a failing per-address instance is a warning of its IP (nobody
		// can use L2TP there: fail-closed), not an apply error of the node
		a.applyL2TPInstances(ctx, instSpec, slots)
		running := shared == nil || a.active(ctx, "xl2tpd")
		a.setService("xl2tpd", svcCores, running, err, []string{"1701/udp"})
	} else {
		if a.active(ctx, "xl2tpd") && !a.Cfg.DryRun {
			a.systemctl(ctx, "disable", "--now", "xl2tpd")
		}
		a.applyL2TPInstances(ctx, nil, nil)
	}
	a.removePPTP(ctx)
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// removePPTP stops and removes a pptpd configured by an agent before
// v1.2.0 (PPTP was removed from Vaslid: insecure). Once, idempotent.
func (a *Agent) removePPTP(ctx context.Context) {
	conf := a.Cfg.sys("/etc/pptpd.conf")
	b, err := os.ReadFile(conf)
	if err != nil || !strings.Contains(string(b), "Managed by vaslid-agent") {
		return
	}
	if !a.Cfg.DryRun {
		a.systemctl(ctx, "disable", "--now", "pptpd")
	}
	os.Remove(conf)
	os.Remove(a.Cfg.sys("/etc/ppp/pptpd-options"))
	a.Log.Info("PPTP removed (pptpd stopped and its configuration deleted; Vaslid v1.2.0 does not offer PPTP)")
}

// l2tpCores: the node's L2TP cores (state normalized).
func l2tpCores(st *contract.NodeState) []contract.L2TPSpec {
	if st == nil || st.StrongSwan == nil {
		return nil
	}
	return sortedL2TP(st.StrongSwan.L2TPCores)
}

// splitL2TP separates the node-wide L2TP core (Local "" or the main
// address: the shared xl2tpd) from the cores bound to other addresses (one
// xl2tpd each).
func splitL2TP(cores []contract.L2TPSpec, main string) (*contract.L2TPSpec, map[string]*contract.L2TPSpec) {
	var shared *contract.L2TPSpec
	bound := map[string]*contract.L2TPSpec{}
	for i := range cores {
		c := &cores[i]
		if c.Local == "" || c.Local == main {
			if shared == nil {
				shared = c
			}
			continue
		}
		if _, ok := bound[c.Local]; !ok {
			bound[c.Local] = c
		}
	}
	return shared, bound
}

// l2tpUsersFor: users of the L2TP daemon a session reached (its pppd
// ipparam). ok false: unknown daemon. With the pre-v1.2.0 model (no core
// bound to an address) every L2TP user is known on every daemon; the IP
// pool admission then decides per address.
func (a *Agent) l2tpUsersFor(st *contract.NodeState, param string) (map[int64]bool, bool) {
	cores := l2tpCores(st)
	shared, bound := splitL2TP(cores, a.poolSharedSrc())
	set := func(c *contract.L2TPSpec) (map[int64]bool, bool) {
		if c == nil {
			return nil, false
		}
		m := map[int64]bool{}
		for _, u := range c.Users {
			m[u.UserID] = true
		}
		return m, true
	}
	if param == "vaslid-l2tp" {
		return set(shared)
	}
	if l2tpParamSlot(param) == 0 {
		return nil, false // not an L2TP daemon of Vaslid (e.g. a pptpd)
	}
	if len(bound) == 0 {
		return set(shared) // per-address daemons of the pre-v1.2.0 model
	}
	local, ok := a.l2tpSlotAddr(param)
	if !ok {
		return nil, false
	}
	return set(bound[local])
}

// ---- collection ----

// CollectOnce gathers deltas from every data plane and records a batch.
func (a *Agent) CollectOnce(ctx context.Context) error {
	// the loop and a policy push (SetPolicyCounted) may collect at the same
	// time; the collectors' baselines are not safe for concurrent use
	a.collectMu.Lock()
	defer a.collectMu.Unlock()
	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	if st == nil {
		return nil
	}
	now := time.Now()
	agg := map[[2]any][2]int64{}
	add := func(proto string, m map[int64][2]int64) {
		for uid, v := range m {
			k := [2]any{uid, proto}
			c := agg[k]
			agg[k] = [2]int64{c[0] + v[0], c[1] + v[1]}
		}
	}
	var sessions []contract.Session
	if st.Xray != nil && len(st.Xray.Inbounds) > 0 {
		rt := &XrayRuntime{Bin: a.xrayBin(), Runner: a.Runner}
		if d, err := rt.Collect(ctx); err == nil {
			// Emails carry the protocol (u7.vless). Counters of the pre-0.1
			// form (u7) are attributed to the user's first xray protocol.
			proto := map[int64]string{}
			for _, ib := range st.Xray.Inbounds {
				for _, u := range ib.Users {
					if _, ok := proto[u.UserID]; !ok {
						proto[u.UserID] = ib.Protocol
					}
				}
			}
			for uid, byProto := range d {
				for p, v := range byProto {
					if p == "" {
						p = firstNonEmpty(proto[uid], "vless")
					}
					add(p, map[int64][2]int64{uid: v})
				}
			}
			for uid, ons := range rt.OnlineIPs(ctx) {
				for _, o := range ons {
					dk := "ip:" + o.IP
					if o.Device > 0 {
						dk = contract.DeviceKeyOf(o.Device)
					}
					sessions = append(sessions, contract.Session{UserID: uid, Protocol: firstNonEmpty(o.Proto, proto[uid], "vless"), DeviceKey: dk, RemoteIP: o.IP})
				}
			}
		} else {
			a.Log.Warn("xray stats", "err", err)
		}
	}
	for _, w := range st.WireGuard {
		if d, s, err := a.wg.Collect(ctx, w, now); err == nil {
			add(contract.ProtoWireGuard, d)
			sessions = append(sessions, s...)
		}
	}
	hyOnline := map[int64]int{}
	for _, h := range st.Hysteria2 {
		if d, on, err := a.hy.Collect(ctx, h.CoreID, now); err == nil {
			add(contract.ProtoHysteria2, d)
			for uid, n := range on {
				hyOnline[uid] += n
			}
		}
	}
	if len(st.Hysteria2) > 0 {
		sessions = append(sessions, a.hySessions(hyOnline)...)
	}
	if ss := st.StrongSwan; ss != nil && (len(ss.IKEv2Cores) > 0 || len(ss.XAuthCores) > 0) {
		if d, s, _, err := a.swan.Collect(ctx, now); err == nil {
			for p, m := range d {
				add(p, m)
			}
			sessions = append(sessions, s...)
		}
	}
	pd, ps := a.ppp.Collect(now)
	for p, m := range pd {
		add(p, m)
	}
	sessions = append(sessions, ps...)

	entries := make([]contract.UsageEntry, 0, len(agg))
	for k, v := range agg {
		if v[0] <= 0 && v[1] <= 0 {
			continue
		}
		entries = append(entries, contract.UsageEntry{UserID: k[0].(int64), Protocol: k[1].(string), Up: v[0], Down: v[1]})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].UserID != entries[j].UserID {
			return entries[i].UserID < entries[j].UserID
		}
		return entries[i].Protocol < entries[j].Protocol
	})
	base := map[string][2]int64{}
	for k, v := range a.wg.BaseCopy() {
		base["wg:"+k] = v
	}
	for k, v := range a.swan.Base {
		base["swan:"+k] = v
	}
	for k, v := range a.ppp.Base {
		base["ppp:"+k] = v
	}
	a.mu.Lock()
	a.lastSess = sessions
	if el := now.Sub(a.lastColl).Seconds(); !a.lastColl.IsZero() && el > 0.2 {
		rates := map[int64]int64{}
		for _, e := range entries {
			rates[e.UserID] += int64(float64(max(e.Up, 0)+max(e.Down, 0)) / el)
		}
		a.rates = rates
	}
	a.lastColl = now
	a.mu.Unlock()
	// Record updates the counters in memory before writing; when the write
	// fails (disk full, measured on a real node) the bytes are kept and sent
	// once stored, and the leases must still be enforced from memory.
	// bytes counted for a user that is already held: traffic that got through
	// after the hold (diagnostics for the lease precision)
	for _, e := range entries {
		if a.isHeld(e.UserID) && e.Up+e.Down > 0 {
			a.Log.Info("bytes counted for a held user", "user", e.UserID, "protocol", e.Protocol, "bytes", e.Up+e.Down)
		}
	}
	err := a.journal.Record(entries, base, now)
	a.collectGen.Add(1)
	// kernel quota: right after a collection the journal holds every byte
	// (pending ~0), the most consistent moment to move thresholds; near the
	// ceiling the loop collects instead of running the lease watch
	if a.kq.Active() {
		_, kc, kl := a.journal.CumSnapshot()
		a.kqArm(kc, kl, nil, true, nil, a.takeKQForce())
	}
	a.mu.Lock()
	if err != nil {
		a.collectErr = "usage journal not saved (usage is kept and sent later; free disk space): " + err.Error()
	} else {
		a.collectErr = ""
	}
	a.mu.Unlock()
	a.evalHolds(ctx)
	a.noteWants(nil, nil)
	a.sweepHeld(ctx, sessions)
	a.sweepRevoked(ctx, sessions)
	a.escalateProxyCut(ctx, st, entries)
	return err
}

// xrayUsersGone returns the users present in before and absent from after.
func xrayUsersGone(before, after *contract.XraySpec) []int64 {
	keep := map[int64]bool{}
	for _, ib := range after.Inbounds {
		for _, u := range ib.Users {
			keep[u.UserID] = true
		}
	}
	seen := map[int64]bool{}
	var out []int64
	for _, ib := range before.Inbounds {
		for _, u := range ib.Users {
			if !keep[u.UserID] && !seen[u.UserID] {
				seen[u.UserID] = true
				out = append(out, u.UserID)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// servedUsers returns every user the state gives access to on any protocol.
func servedUsers(st *contract.NodeState) map[int64]bool {
	out := map[int64]bool{}
	if st == nil {
		return out
	}
	if st.Xray != nil {
		for _, ib := range st.Xray.Inbounds {
			for _, u := range ib.Users {
				out[u.UserID] = true
			}
		}
	}
	for _, w := range st.WireGuard {
		for _, p := range w.Peers {
			out[p.UserID] = true
		}
	}
	for _, h := range st.Hysteria2 {
		for _, u := range h.Users {
			out[u.UserID] = true
		}
	}
	pass := func(us []contract.PassUser) {
		for _, u := range us {
			out[u.UserID] = true
		}
	}
	if ss := st.StrongSwan; ss != nil {
		for _, k := range ss.IKEv2Cores {
			pass(k.Users)
		}
		for _, x := range ss.XAuthCores {
			pass(x.Users)
		}
		for _, l := range ss.L2TPCores {
			pass(l.Users)
		}
	}
	return out
}

// sweepRevoked ends the remaining sessions of users this node no longer
// serves at all (deleted, disabled, expired, over quota): the new state
// removes their credentials, but IKE SAs, PPP links, Hysteria2 and Xray
// connections that are already open stay up until something closes them.
// The panel kicks the users it saw connected; this also covers sessions
// newer than the panel's last poll, within one collection.
func (a *Agent) sweepRevoked(ctx context.Context, sessions []contract.Session) {
	a.mu.Lock()
	served := servedUsers(a.state)
	have := a.state != nil
	a.mu.Unlock()
	if !have {
		return
	}
	done := map[int64]bool{}
	for _, s := range sessions {
		if served[s.UserID] || done[s.UserID] {
			continue
		}
		done[s.UserID] = true
		a.Log.Info("session of a user this node no longer serves: ending it", "user", s.UserID, "protocol", s.Protocol)
		a.Kick(ctx, contract.KickRequest{UserID: s.UserID})
	}
}

// sweepHeld ends every remaining session of a held user on the protocols
// whose credentials live in files (IKEv2, XAuth, L2TP, PPTP) and on
// Hysteria2. The admission gates (VICI secrets, ip-up hook, hysteria auth)
// normally refuse such sessions; this safety net closes any gap within one
// collection — e.g. a session made right after a charon restart, before the
// event connection was back.
func (a *Agent) sweepHeld(ctx context.Context, sessions []contract.Session) {
	for _, s := range sessions {
		switch s.Protocol {
		case contract.ProtoIKEv2, contract.ProtoIPsec, contract.ProtoL2TP, contract.ProtoPPTP, contract.ProtoHysteria2:
		default:
			continue
		}
		if a.isHeld(s.UserID) {
			a.Log.Info("held user still connected: ending the session", "user", s.UserID, "protocol", s.Protocol)
			a.Kick(ctx, contract.KickRequest{UserID: s.UserID, Protocol: s.Protocol, DeviceKey: s.DeviceKey})
		}
	}
}

// fileDigest is the hex sha256 of a file ("" when unreadable).
func fileDigest(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// Usage returns unacknowledged batches and live sessions.
func (a *Agent) Usage(ack int64, ackEpoch string) (*contract.UsageResponse, error) {
	epoch, batches, acked, gap, batchCum, err := a.journal.PendingGap(ack, ackEpoch)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	sess := append([]contract.Session(nil), a.lastSess...)
	a.mu.Unlock()
	return &contract.UsageResponse{Epoch: epoch, Batches: batches, Sessions: sess, Counters: a.counters(), AckedSeq: acked, GapCum: gap, BatchCum: batchCum}, nil
}

// Status reports health.
// State returns a copy of the state the agent applied last (nil before
// the first apply). Tests and diagnostics.
func (a *Agent) State() *contract.NodeState {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state == nil {
		return nil
	}
	b, _ := json.Marshal(a.state)
	var out contract.NodeState
	json.Unmarshal(b, &out)
	return &out
}

func (a *Agent) Status() *contract.Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := &contract.Status{AgentVersion: version.Version, ContractVersion: version.ContractVersion, AppliedRevision: a.applied, ApplyError: joinErr(a.applyErr, a.collectErr),
		XrayVersion: a.xrayVersion, PublicIP: a.publicIP, System: a.sampler.Last(), Services: []contract.ServiceStatus{}, Warnings: append(append([]string(nil), a.warnings...), a.poolWarn...),
		Features: Features(), IPs: append([]contract.IPObservation(nil), a.poolObs...)}
	if a.tun != nil {
		st.Tunnels = a.tunStatus() // own lock (a.mu is never taken under it)
	}
	if a.certs != nil {
		st.Certs = a.certs.Status() // c.mu is taken under a.mu only here
	}
	names := make([]string, 0, len(a.services))
	for n := range a.services {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		st.Services = append(st.Services, *a.services[n])
	}
	return st
}

// Kick terminates sessions (device-limit enforcement or quota cut-off).
func (a *Agent) Kick(ctx context.Context, k contract.KickRequest) error {
	t0 := time.Now()
	defer func() {
		a.Log.Info("kick", "user", k.UserID, "protocol", k.Protocol, "device", k.DeviceKey, "ms", time.Since(t0).Milliseconds())
	}()
	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	if st == nil {
		return nil
	}
	reapply := false
	until := time.Now().Add(10 * time.Minute)
	switch {
	case k.Protocol == contract.ProtoL2TP || k.Protocol == contract.ProtoPPTP:
		a.ppp.Kick(ctx, k.UserID, k.Protocol, k.DeviceKey)
	case k.Protocol == contract.ProtoIKEv2 || k.Protocol == contract.ProtoIPsec:
		if strings.HasPrefix(k.DeviceKey, "ike:") {
			a.Runner.Run(ctx, "swanctl", "--terminate", "--ike-id", strings.TrimPrefix(k.DeviceKey, "ike:"), "--force")
		}
	case k.Protocol == contract.ProtoHysteria2:
		// Refuse this device's address for a while, then drop the user's
		// connections; the user's other devices re-authenticate at once.
		if ip, ok := strings.CutPrefix(k.DeviceKey, "hy2ip:"); ok {
			a.mu.Lock()
			a.kickedHy[strconv.FormatInt(k.UserID, 10)+"|"+ip] = kick{until: until}
			a.mu.Unlock()
		}
		if d, ok := strings.CutPrefix(k.DeviceKey, "dev:"); ok {
			// one app device credential (W-16): refuse and drop only it
			did, _ := strconv.ParseInt(d, 10, 64)
			a.mu.Lock()
			a.kickedHy[strconv.FormatInt(k.UserID, 10)+"|dev:"+d] = kick{until: until}
			a.mu.Unlock()
			for _, h := range st.Hysteria2 {
				a.hy.Kick(ctx, h.CoreID, nil, contract.DeviceEmail(k.UserID, did))
			}
			return nil
		}
		for _, h := range st.Hysteria2 {
			a.hy.Kick(ctx, h.CoreID, []int64{k.UserID}, hyDeviceNames(h, []int64{k.UserID})...)
		}
	case k.Protocol == contract.ProtoWireGuard && strings.HasPrefix(k.DeviceKey, "dev:"):
		// an app device's own key (W-16): remove only that peer for a while
		a.mu.Lock()
		a.kickedXray[strconv.FormatInt(k.UserID, 10)+"|"+k.DeviceKey] = kick{until: until}
		a.mu.Unlock()
		reapply = true
	case k.Protocol == contract.ProtoWireGuard:
		// A wireguard key is one device: remove the peer temporarily.
		a.mu.Lock()
		a.kickedUsers[k.UserID] = kick{until: until}
		a.mu.Unlock()
		reapply = true
	case strings.HasPrefix(k.DeviceKey, "dev:"):
		// one app device credential (W-16): block its emails in routing,
		// close its connections; the user's other devices stay
		did, err := strconv.ParseInt(strings.TrimPrefix(k.DeviceKey, "dev:"), 10, 64)
		if err != nil || did <= 0 {
			return nil
		}
		a.mu.Lock()
		a.kickedXray[strconv.FormatInt(k.UserID, 10)+"|dev:"+strconv.FormatInt(did, 10)] = kick{until: until}
		a.mu.Unlock()
		err = a.reapply(ctx)
		a.xconn.read()
		a.killXrayDevices(ctx, st.Xray, map[int64]bool{did: true}, nil)
		return err
	case strings.HasPrefix(k.DeviceKey, "ip:"):
		ip := NormalizeIP(strings.TrimPrefix(k.DeviceKey, "ip:"))
		a.mu.Lock()
		a.kickedXray[strconv.FormatInt(k.UserID, 10)+"|"+ip] = kick{until: until}
		a.mu.Unlock()
		err := a.reapply(ctx)
		a.xconn.read()
		// only this user's connections from that IP (others behind it stay)
		a.killXrayUsers(ctx, st.Xray, []int64{k.UserID}, ip, []string{ip})
		return err
	case k.Protocol == "" && k.DeviceKey == "":
		// Full cut-off (quota/expiry): terminate everything of the user now.
		// The panel already pushed a state without the user (xray rmu); the
		// established xray sockets from the user's IPs are closed here.
		a.mu.Lock()
		var ips []string
		for _, s := range a.lastSess {
			if s.UserID == k.UserID && strings.HasPrefix(s.DeviceKey, "ip:") {
				ips = append(ips, NormalizeIP(s.RemoteIP))
			}
		}
		a.mu.Unlock()
		// plus connections newer than the last collection (from xray itself)
		ips = append(ips, a.xrayLiveIPs(ctx, st, []int64{k.UserID})...)
		a.xconn.read()
		a.killXrayUsers(ctx, st.Xray, []int64{k.UserID}, "", ips)
		a.ppp.Kick(ctx, k.UserID, "", "")
		for _, h := range st.Hysteria2 {
			a.hy.Kick(ctx, h.CoreID, []int64{k.UserID}, hyDeviceNames(h, []int64{k.UserID})...)
		}
		if sas, err := a.swan.ListSAs(ctx); err == nil {
			for _, sa := range sas {
				if uid, ok := contract.ParseUserEmail(sa.Identity); ok && uid == k.UserID {
					a.Runner.Run(ctx, "swanctl", "--terminate", "--ike-id", strconv.Itoa(sa.ID), "--force")
				}
			}
		}
	}
	if reapply {
		return a.reapply(ctx)
	}
	return nil
}

// Loop runs periodic collection and telemetry until ctx ends.
func (a *Agent) Loop(ctx context.Context) {
	a.sampler.Sample()
	go func() {
		if err := a.ServeHysteriaAuth(ctx); err != nil {
			a.Log.Error("hysteria auth listener", "err", err)
		}
	}()
	// a certificate obtained in the background: re-apply so the services
	// switch from the temporary self-signed certificate to it
	a.restoreOSAddrs(ctx)
	if !a.Cfg.DryRun && a.ensureNetworkdDropIn() {
		a.Log.Info("systemd-networkd told to keep the agent's rules and routes (networkd.conf.d/60-vaslid-agent.conf)")
	}
	a.certs.Runner, a.certs.LocalFor = a.Runner, a.acmeLocalFor
	SweepACMERedirect(ctx, a.Runner)
	a.certs.OnObtained = func() {
		if err := a.reapply(ctx); err != nil {
			a.Log.Warn("re-apply after certificate", "err", err)
		}
	}
	if err := a.reapply(ctx); err != nil {
		a.Log.Warn("re-apply on start", "err", err)
	}
	go a.discoverPublicIP(ctx)
	reshapeNow := a.reshapeCh
	a.swan.OnUp = func() {
		select {
		case reshapeNow <- struct{}{}:
		default:
		}
	}
	a.swan.OnEstablished = func(sas []IKESA) {
		a.swanTerminateHeld(context.Background(), sas)
		a.poolTerminateForeign(context.Background(), sas)
	}
	a.swan.OnConnect = func() {
		// under applyMu: an apply that restarted charon finishes first, so
		// fail-closed compares with the state it applied (not an older one
		// that would unload the secrets of users it just added)
		a.applyMu.Lock()
		defer a.applyMu.Unlock()
		a.swanSynced.Store(false) // charon (re)started from its file: full load next
		a.mu.Lock()
		st := a.state
		a.mu.Unlock()
		a.swanFailClosed(context.Background(), a.effectiveState(st))
	}
	if !a.Cfg.DryRun {
		a.xconn.path = a.Cfg.sys(XrayAccessLog)
		go a.runXrayConnTracker(ctx)
		go a.tunLoop(ctx)
		go a.swan.Monitor(ctx, func() bool {
			a.mu.Lock()
			defer a.mu.Unlock()
			return a.state != nil && a.state.StrongSwan != nil && (len(a.state.StrongSwan.IKEv2Cores) > 0 || len(a.state.StrongSwan.XAuthCores) > 0)
		})
	}
	a.healXray(ctx) // the running xray may predate this agent (crash, update)
	// 5 s like the panel poll: the quota overrun is speed x (collect + poll delay)
	collect := time.NewTicker(5 * time.Second)
	fast := time.NewTicker(leaseLandEvery) // lease landing; every 4th tick: the 100 ms watch
	fastN := 0
	defer fast.Stop()
	sample := time.NewTicker(5 * time.Second)
	heal := time.NewTicker(time.Minute)
	defer collect.Stop()
	defer sample.Stop()
	defer heal.Stop()
	for {
		select {
		case <-ctx.Done():
			a.CollectOnce(context.Background())
			return
		case <-sample.C:
			a.sampler.Sample()
		case <-reshapeNow:
			a.reshape(ctx) // a new IKEv2/XAuth session: shape it now
		case <-fast.C:
			fastN++
			if fastN%int(leaseWatchEvery/leaseLandEvery) != 0 {
				// between the 100 ms ticks: only users whose lease is ending
				if a.leaseLand(ctx) {
					if !a.kq.Active() {
						a.evalHolds(ctx) // cut first (see below)
					}
					if err := a.CollectOnce(ctx); err != nil {
						a.Log.Error("collect", "err", err)
					}
				}
				continue
			}
			if a.reshapePending.Load() {
				a.reshape(ctx)
			}
			if a.softHoldDue() {
				a.evalHolds(ctx) // no raise came: take the user out
			}
			if time.Since(a.devCheckAt) >= deviceCheckEvery {
				a.devCheckAt = time.Now()
				a.xrayDeviceCheck(ctx)
			}
			if time.Since(a.shareCheckAt) >= shareCheckEvery {
				a.shareCheckAt = time.Now()
				a.sharedSpeedCheck(ctx)
			}
			near := a.nearLimit()
			hit := !near && a.leaseWatch(ctx)
			if hit && !a.kq.Active() {
				// cut first, collect after: the collection (every data
				// plane, journal fsync) took ~100-200 ms at line rate in
				// which the user kept transferring (real test, dev.101:
				// +17..20 MB before and +14..27 MB after the hold per node).
				// With the kernel quota the kernel stops the user at its
				// threshold anyway, so the hold (a soft hold that asks the
				// panel) comes from the collection: the panel's top-up
				// then reads the bytes just spent and their rate. Held
				// first, it read the counters of the last collection and
				// saw an idle node (real nodes, dev.266: a switch in the
				// last 256 MiB cut after the 2 MiB seed in 2 of 4 runs).
				a.evalHolds(ctx)
			}
			if near || hit {
				if err := a.CollectOnce(ctx); err != nil {
					a.Log.Error("collect", "err", err)
				}
			}
		case <-collect.C:
			if err := a.CollectOnce(ctx); err != nil {
				a.Log.Error("collect", "err", err)
			}
			a.expireKicks(ctx)
			a.reshape(ctx)
		case <-heal.C:
			a.healXray(ctx)
			if !a.Cfg.DryRun && a.routingDrift(ctx) {
				a.Log.Warn("policy rules or routing tables removed outside the agent (systemd-networkd?); re-applying")
				if err := a.reapplyRouting(ctx); err != nil {
					a.Log.Warn("re-apply after routing drift", "err", err)
				}
			}
			if !a.Cfg.DryRun && a.poolActive() && (a.net.PoolDrift(ctx) || a.poolAddrDrift(ctx)) {
				a.Log.Warn("ip pool rules or addresses changed outside the agent; re-applying")
				if err := a.reapply(ctx); err != nil {
					a.Log.Warn("re-apply after pool drift", "err", err)
				}
			}
			a.refreshGuard(ctx)
		}
	}
}

func (a *Agent) discoverPublicIP(ctx context.Context) {
	// Ask the kernel which source address reaches the internet; no external call.
	conn, err := net.Dial("udp", "1.1.1.1:53")
	if err == nil {
		ip := conn.LocalAddr().(*net.UDPAddr).IP.String()
		conn.Close()
		a.mu.Lock()
		a.publicIP = ip
		a.mu.Unlock()
	}
}

// Ping measures TCP connect latency from the node to target.
func Ping(ctx context.Context, target string) contract.PingResult {
	start := time.Now()
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return contract.PingResult{Target: target, RTTms: -1, Error: err.Error()}
	}
	c.Close()
	return contract.PingResult{Target: target, RTTms: time.Since(start).Milliseconds()}
}

// expireKicks re-applies the state once a temporary device-limit block ends,
// so the device can connect again without waiting for a panel change.
func (a *Agent) expireKicks(ctx context.Context) {
	now := time.Now()
	expired := false
	a.mu.Lock()
	for _, k := range a.kickedUsers {
		if !now.Before(k.until) {
			expired = true
		}
	}
	for _, k := range a.kickedXray {
		if !now.Before(k.until) {
			expired = true
		}
	}
	for key, k := range a.kickedHy {
		if !now.Before(k.until) {
			delete(a.kickedHy, key) // the auth hook stops refusing; no re-apply needed
		}
	}
	st := a.state
	a.mu.Unlock()
	if expired && st != nil {
		if err := a.reapply(ctx); err != nil {
			a.Log.Warn("re-apply after kick expiry", "err", err)
		}
	}
}

// reshape re-evaluates the speed limits that depend on live sessions
// (PPP interfaces, IKEv2/XAuth virtual IPs). Found on a real node: sessions
// that connected after the last Apply were never shaped. Netfilter.Apply is
// a no-op when nothing changed.
func (a *Agent) reshape(ctx context.Context) {
	if a.Cfg.DryRun {
		return
	}
	// Never wait for a running apply: the agent loop calls this, and waiting
	// stopped usage collection and byte-lease enforcement for the whole apply
	// (real node, 5000 users: no usage for minutes). The apply ends with the
	// full shaper anyway; the loop retries the reshape on its next tick.
	if !a.applyMu.TryLock() {
		a.reshapePending.Store(true)
		return
	}
	defer a.applyMu.Unlock()
	a.reshapePending.Store(false)
	a.mu.Lock()
	st, base := a.state, a.basePlan
	a.mu.Unlock()
	if err := a.kqSync(ctx, st); err != nil {
		a.Log.Warn("kernel quota", "err", err)
	}
	st = a.effectiveState(st)
	if st == nil || base == nil || (len(st.SpeedLimits) == 0 && !a.poolActive()) {
		return
	}
	plan := base.clone()
	a.shapeDynamic(st, plan)
	if err := a.net.Apply(ctx, *plan); err != nil {
		a.Log.Warn("reshape", "err", err)
	}
}

// withSSPlaceholder returns a copy of spec whose Shadowsocks-2022 inbounds
// carry the node's reserved user. Found on a real node: with no users xray
// builds a single-user SS-2022 inbound whose password is the server key - a
// key every user's link contains - so once all users of an inbound were cut
// off, a former user could connect with the server key alone (no quota), and
// live user additions failed ("proxy is not a UserManager").
func (a *Agent) withSSPlaceholder(x *contract.XraySpec) contract.XraySpec {
	spec := *x
	spec.Inbounds = make([]contract.XrayInbound, len(x.Inbounds))
	for i, ib := range x.Inbounds {
		if ib.Protocol == "shadowsocks" && ib.SSServerKey != "" {
			ib.SSPlaceholder = a.ssPlaceholderKey(ib.SSMethod)
		}
		spec.Inbounds[i] = ib
	}
	return spec
}

// ssPlaceholderKey is a random node-local key (never in any link), sized for
// the SS-2022 method and persisted so the rendered config stays stable.
func (a *Agent) ssPlaceholderKey(method string) string {
	p := filepath.Join(a.Cfg.DataDir, "ss-reserved.key")
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) != 32 {
		raw = make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return ""
		}
		writeFileAtomic(p, raw, 0o600)
	}
	n := 32
	if strings.Contains(method, "128") {
		n = 16
	}
	return base64.StdEncoding.EncodeToString(raw[:n])
}

func joinErr(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "\n" + b
}

// wgRemoveLive removes from a running interface every peer that is not in
// the desired spec (or is blocked), without writing any file.
func (a *Agent) wgRemoveLive(ctx context.Context, iface string, w contract.WireGuardSpec, blocked map[string]bool) {
	if a.Cfg.DryRun {
		return
	}
	out, err := a.Runner.Run(ctx, "wg", "show", iface, "peers")
	if err != nil {
		return
	}
	keep := map[string]bool{}
	for _, p := range w.Peers {
		if !blocked[p.PublicKey] {
			keep[p.PublicKey] = true
		}
	}
	for _, k := range strings.Fields(string(out)) {
		if !keep[k] {
			a.Runner.Run(ctx, "wg", "set", iface, "peer", k, "remove")
		}
	}
}

// kickedDeviceIDs: app device credentials (W-16) currently kicked by the
// device limit ("uid|dev:N" entries).
func (a *Agent) kickedDeviceIDs() map[int64]bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[int64]bool{}
	for key, k := range a.kickedXray {
		if _, d, ok := strings.Cut(key, "|dev:"); ok && time.Now().Before(k.until) {
			if did, err := strconv.ParseInt(d, 10, 64); err == nil {
				out[did] = true
			}
		}
	}
	return out
}

// acmeLocalFor maps the addresses domain resolves to onto this node's local
// addresses: a pool address by its public IP (AWS EIP -> private IP), or an
// address configured on an interface (Hetzner Floating IP, main IP).
func (a *Agent) acmeLocalFor(domain string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := a.Resolve(ctx, domain)
	if err != nil {
		return nil
	}
	pub := map[string]string{}
	a.mu.Lock()
	if a.state != nil && a.state.IPPool != nil {
		for _, p := range a.state.IPPool.IPs {
			if p.PublicIP != "" && p.LocalIP != "" {
				pub[p.PublicIP] = p.LocalIP
			}
		}
	}
	if a.publicIP != "" && pub[a.publicIP] == "" {
		pub[a.publicIP] = "" // main address: found on an interface below
	}
	a.mu.Unlock()
	onHost := map[string]bool{}
	for _, l := range a.localAddrs(ctx) {
		onHost[l.ip] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, r := range res {
		l := pub[r]
		if l == "" && onHost[r] {
			l = r
		}
		if l == "" || !onHost[l] || seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, l)
	}
	return out
}

// sysModuleDir lists the loaded and built-in kernel modules (a variable for tests).
var sysModuleDir = "/sys/module"

// moduleLoaded reports whether the kernel already has module name, loaded or built in.
func moduleLoaded(name string) bool {
	st, err := os.Stat(filepath.Join(sysModuleDir, name))
	return err == nil && st.IsDir()
}
