// Package nodes is the panel side of node management: it polls every agent
// every 5 seconds over mutual TLS, pushes desired state, ingests usage
// exactly once, synchronises live sessions, enforces the shared quota and
// the cross-protocol device limit, and builds the node install commands.
package nodes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/certs"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/version"
)

// PollInterval is how often each node is checked (spec: every 5 seconds).
const PollInterval = 5 * time.Second

// Manager coordinates all nodes.
type Manager struct {
	S   *store.Store
	CA  *certs.CA
	Env func() protocols.Env
	Log *slog.Logger
	// Dial overrides the agent address (tests).
	Dial func(n *store.Node) string
	// GeoLookup resolves IP -> country/provider ("" disables).
	GeoURL string
	// GeoURL2: fallback lookup service, {ip} replaced (v1.4.0)
	GeoURL2 string

	mu sync.Mutex
	// speedKey is the last shared speed-limit split (checkSpeedShare).
	speedKey string
	// noPolicy: nodes whose agent predates /v1/policy (until it updates).
	noPolicy  map[int64]bool
	agentVers map[int64]string
	clients   map[int64]*http.Client
	busy      map[int64]bool
	// syncMu serializes syncs of one node (poll cycle, SyncNow after admin
	// changes): parallel state pushes queued behind a long apply and were
	// abandoned by the panel while the agent still ran them.
	syncMu  map[int64]*sync.Mutex
	devSent map[int64]string // device leases last confirmed per node (JSON)
	// relay tunnels (tunnels.go): ports the relay cannot carry, last auto recovery
	tunSkipped map[int64]string
	tunRecover map[int64]time.Time
	kick       chan struct{}
	geoDone    map[int64]string
	geoFail    map[string]time.Time // address -> last failed lookup (v1.4.0)
	// instance is this panel's fencing identity (store.PanelInstance),
	// sent on every agent request
	instance atomic.Value
	seenGen  int64 // newest generation a refusing node reported (under mu)
	reviewMu sync.Mutex
	// policyMu serializes lease/speed planning passes (poll cycle, SyncNow,
	// lease top-up requests): a pass is "lower, confirm, then raise", and
	// two interleaved passes could raise from each other's stale rows
	policyMu sync.Mutex
	waiters  map[int64]bool // nodes with a running lease long-poll (under mu)
	// asked: users that asked a node for a top-up (GET /v1/wait), raised by
	// the next policy push whatever the hysteresis (under mu)
	asked map[int64]map[int64]bool
}

// ErrSuperseded: the agent is held by another panel instance (fencing).
var ErrSuperseded = errors.New("این نود توسط نمونه دیگری از پنل مدیریت می‌شود (پنلی که بعد از این پنل از بکاپ بازیابی شده، یا نسخه دیگری از همین پنل). اگر این پنل باید مدیر نودها باشد، در صفحه نودها «در اختیار گرفتن نودها» را بزنید")

// PanelInstance returns (and caches) this panel's instance.
func (m *Manager) PanelInstance(ctx context.Context) string {
	if v, ok := m.instance.Load().(string); ok && v != "" {
		return v
	}
	v, err := m.S.PanelInstance(ctx)
	if err != nil {
		return ""
	}
	m.instance.Store(v)
	return v
}

// noteGeneration remembers the newest panel generation a node reported
// when it refused this panel.
func (m *Manager) noteGeneration(g int64) {
	m.mu.Lock()
	if g > m.seenGen {
		m.seenGen = g
	}
	m.mu.Unlock()
}

// TakeOver raises this panel's generation above every generation the nodes
// reported: every node this panel reaches from now on refuses the other
// instance (the other one may have been raised by a restore meanwhile).
func (m *Manager) TakeOver(ctx context.Context) (string, error) {
	m.mu.Lock()
	seen := m.seenGen
	m.mu.Unlock()
	v, err := m.S.RaisePanelInstanceAbove(ctx, seen)
	if err != nil {
		return "", err
	}
	m.instance.Store(v)
	m.Trigger()
	return v, nil
}

// NewManager creates a manager.
func NewManager(s *store.Store, ca *certs.CA, env func() protocols.Env, log *slog.Logger) *Manager {
	return &Manager{S: s, CA: ca, Env: env, Log: log, clients: map[int64]*http.Client{}, busy: map[int64]bool{}, syncMu: map[int64]*sync.Mutex{}, devSent: map[int64]string{}, noPolicy: map[int64]bool{}, agentVers: map[int64]string{}, kick: make(chan struct{}, 1), geoDone: map[int64]string{},
		GeoURL: "https://ipwho.is/", GeoURL2: "https://ipapi.co/{ip}/json/"}
}

func (m *Manager) client(id int64) *http.Client {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.clients[id]; ok {
		return c
	}
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: m.CA.ClientTLS(id, m.pins(id)), MaxIdleConnsPerHost: 2, IdleConnTimeout: 60 * time.Second, Proxy: nil}}
	m.clients[id] = c
	return c
}

// pins returns the certificate fingerprints accepted from node id, read at
// every TLS handshake so revocation and rotation take effect at once.
func (m *Manager) pins(id int64) func() ([]string, error) {
	return func() ([]string, error) { return m.S.NodeCertPins(context.Background(), id) }
}

// Forget drops a cached client (node address/cert changed).
func (m *Manager) Forget(id int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.clients[id]; ok {
		c.CloseIdleConnections()
		delete(m.clients, id)
	}
	delete(m.geoDone, id)
}

func (m *Manager) baseURL(n *store.Node) string {
	if m.Dial != nil {
		return m.Dial(n)
	}
	return "https://" + net.JoinHostPort(n.Address, strconv.Itoa(n.AgentPort))
}

func (m *Manager) call(ctx context.Context, n *store.Node, method, path string, in, out any, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, m.baseURL(n)+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if inst := m.PanelInstance(ctx); inst != "" {
		req.Header.Set("X-Vaslid-Panel-Instance", inst)
	}
	c := m.client(n.ID)
	if v, ok := ctx.Value(clientKey{}).(*http.Client); ok {
		c = v
	}
	if c.Timeout > 0 && timeout > c.Timeout {
		// the client's default limit would end a longer call first
		cc := *c
		cc.Timeout = timeout
		c = &cc
	}
	resp, err := c.Do(req)
	if err != nil {
		return humanNetErr(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error      string `json:"error"`
			Code       string `json:"code"`
			Generation int64  `json:"generation"`
		}
		json.Unmarshal(raw, &e)
		if resp.StatusCode == http.StatusConflict && e.Code == "panel_superseded" {
			m.noteGeneration(e.Generation)
			return ErrSuperseded
		}
		return fmt.Errorf("agent HTTP %d: %s", resp.StatusCode, e.Error)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func humanNetErr(err error) error {
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"):
		return errors.New("اتصال رد شد: ایجنت روی پورت مشخص‌شده اجرا نیست یا فایروال پورت را بسته است")
	case strings.Contains(s, "i/o timeout"), strings.Contains(s, "deadline exceeded"):
		return errors.New("مهلت اتصال تمام شد: سرور نود در دسترس نیست یا پورت ایجنت مسدود است")
	case strings.Contains(s, "no such host"):
		return errors.New("آدرس نود قابل resolve نیست (DNS)")
	case strings.Contains(s, "certificate"), strings.Contains(s, "tls"):
		return fmt.Errorf("احراز هویت TLS با ایجنت ناموفق بود (نود باید دوباره با دستور نصب ثبت شود): %v", err)
	}
	return err
}

// Trigger requests an immediate sync of all nodes (after admin changes).
func (m *Manager) Trigger() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// Changed marks the desired state of all nodes dirty and syncs now.
func (m *Manager) Changed(ctx context.Context) {
	m.S.BumpRevisions(ctx, nil)
	m.Trigger()
}

// Run polls nodes until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	m.rerenderAfterUpdate(ctx)
	t := time.NewTicker(PollInterval)
	defer t.Stop()
	statusTick := time.NewTicker(30 * time.Second)
	defer statusTick.Stop()
	certTick := time.NewTicker(time.Hour)
	defer certTick.Stop()
	go m.geoLoop(ctx)
	for {
		m.cycle(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.kick:
			time.Sleep(300 * time.Millisecond) // debounce bursts of edits
		case <-certTick.C:
			m.renewCerts(ctx)
		case <-statusTick.C:
			if changed, err := m.S.RefreshStatuses(ctx); err == nil && len(changed) > 0 {
				m.S.BumpRevisions(ctx, nil)
				m.cutOff(ctx, changed)
			}
		}
	}
}

// syncWait bounds how long a poll cycle waits for the node syncs before it
// enforces expiry, byte leases and device limits.
const syncWait = 2 * PollInterval

func (m *Manager) cycle(ctx context.Context) {
	m.tunnelPorts(ctx) // before the states are rendered
	ns, err := m.S.ListNodes(ctx)
	if err != nil {
		m.Log.Error("list nodes", "err", err)
		return
	}
	var wg sync.WaitGroup
	for _, n := range ns {
		m.mu.Lock()
		if m.busy[n.ID] {
			m.mu.Unlock()
			continue
		}
		m.busy[n.ID] = true
		m.mu.Unlock()
		wg.Add(1)
		go func(n *store.Node) {
			defer wg.Done()
			defer func() { m.mu.Lock(); delete(m.busy, n.ID); m.mu.Unlock() }()
			m.SyncNode(ctx, n)
		}(n)
	}
	// Expiry, leases and device limits must not wait for one slow node (a
	// hanging apply can take ~2 min of timeouts): after syncWait they run with
	// the nodes that answered; slow syncs finish in the background (busy flag).
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		return
	case <-time.After(syncWait):
		m.Log.Warn("a node sync is slow; enforcing expiry and policies meanwhile")
	}
	if gone, err := m.S.ExpireDue(ctx); err == nil && len(gone) > 0 {
		m.S.BumpRevisions(ctx, nil)
		m.cutOff(ctx, gone)
	}
	m.pushPolicies(ctx)
	m.enforceDevices(ctx)
	m.startLeaseWaiters(ctx, ns)
	m.tunnelHealth(ctx)
}

// SyncResult is shown after pressing "همگام سازی".
type SyncResult struct {
	Online  bool   `json:"online"`
	Error   string `json:"error,omitempty"`
	Applied int64  `json:"applied_revision"`
	Latency int64  `json:"latency_ms"`
}

// SyncNow synchronises one node immediately.
func (m *Manager) SyncNow(ctx context.Context, id int64) (*SyncResult, error) {
	// "push state now": a node already at its desired revision gets the
	// state again (rendered by this panel), not only a poll
	m.S.BumpRevisions(ctx, []int64{id})
	n, err := m.S.GetNode(ctx, id)
	if err != nil {
		return nil, err
	}
	m.Forget(id)
	res := m.SyncNode(ctx, n)
	if res.Online {
		m.pushPolicies(ctx)
	}
	return res, nil
}

// SyncNode polls one node: status, state push, usage, sessions.
func (m *Manager) SyncNode(ctx context.Context, n *store.Node) *SyncResult {
	m.mu.Lock()
	l := m.syncMu[n.ID]
	if l == nil {
		l = &sync.Mutex{}
		m.syncMu[n.ID] = l
	}
	m.mu.Unlock()
	l.Lock()
	defer l.Unlock()
	if fresh, err := m.S.GetNode(ctx, n.ID); err == nil {
		n = fresh // may have changed while waiting
	}
	res := &SyncResult{}
	if !n.Enrolled {
		m.S.UpdateNodeHealth(ctx, n.ID, store.NodeHealthUpdate{Status: "pending", Error: "نود هنوز ثبت نشده است؛ دستور نصب را روی سرور نود اجرا کنید یا از نصب خودکار SSH استفاده کنید"})
		res.Error = "not enrolled"
		return res
	}
	start := time.Now()
	var st contract.Status
	if err := m.call(ctx, n, http.MethodGet, "/v1/status", nil, &st, 6*time.Second); err != nil {
		status := "offline"
		if errors.Is(err, ErrSuperseded) {
			status = "error"
		}
		m.S.UpdateNodeHealth(ctx, n.ID, store.NodeHealthUpdate{Status: status, Error: err.Error()})
		m.S.CloseNodeSessions(ctx, n.ID)
		res.Error = err.Error()
		return res
	}
	res.Latency = time.Since(start).Milliseconds()
	res.Online = true
	// after a restore: compare with the node's applied state before this
	// panel pushes anything to it (restorereview.go)
	if m.S.Setting(ctx, store.SetRestoreReview) != "" {
		m.restoreReview(ctx, n)
	}
	m.mu.Lock()
	prevVer, known := m.agentVers[n.ID]
	if prevVer != st.AgentVersion { // updated agent: try the policy channel again
		m.agentVers[n.ID] = st.AgentVersion
		delete(m.noPolicy, n.ID)
	}
	m.mu.Unlock()
	if (known && prevVer != st.AgentVersion) || n.AgentVersion != st.AgentVersion {
		// another agent version may have other capabilities (e.g. the IP
		// pool): the node state depends on them, so render it again. Found
		// on a real node: after an agent upgrade the dedicated-IP owners
		// stayed held off because the state was not re-rendered.
		m.S.UpdateNodeHealth(ctx, n.ID, store.NodeHealthUpdate{Status: n.Status, Error: n.LastError, AgentVersion: st.AgentVersion, XrayVersion: st.XrayVersion,
			PublicIP: st.PublicIP, AppliedRevision: st.AppliedRevision, Health: st, Seen: true})
		// the other side of a tunnel renders it only while both agents have
		// the tunnel feature: render the tunnel peers again too (found on a
		// real relay: after its exit node was rolled back and upgraded again,
		// the relay never got the tunnel back)
		m.S.BumpRevisions(ctx, append([]int64{n.ID}, m.tunnelPeers(ctx, n.ID)...))
		if fresh, err := m.S.GetNode(ctx, n.ID); err == nil {
			n = fresh
		}
		if protocols.NodeHasFeature(n, protocols.FeatureL2TPPool) {
			m.syncL2TPHosts(ctx, n.ID)
		}
	}
	if st.ContractVersion != version.ContractVersion {
		msg := fmt.Sprintf("نسخه ایجنت (%s، قرارداد v%d) با پنل (قرارداد v%d) سازگار نیست؛ نود را آپدیت کنید", st.AgentVersion, st.ContractVersion, version.ContractVersion)
		m.S.UpdateNodeHealth(ctx, n.ID, store.NodeHealthUpdate{Status: "error", Error: msg, Seen: true, AgentVersion: st.AgentVersion, Health: st})
		res.Error = msg
		return res
	}
	applied := st.AppliedRevision
	applyErr := st.ApplyError
	if n.DesiredRevision != applied || applied == 0 {
		env := protocols.Env{}
		if m.Env != nil {
			env = m.Env()
		}
		sn, err := protocols.LoadSnapshot(ctx, m.S, env)
		if err == nil {
			rev := n.DesiredRevision
			if rev == 0 {
				rev = 1
			}
			state := sn.BuildNodeState(n.ID, rev)
			var out struct {
				Applied int64  `json:"applied_revision"`
				Error   string `json:"error"`
			}
			if err := m.call(ctx, n, http.MethodPut, "/v1/state", state, &out, 90*time.Second); err != nil {
				applyErr = err.Error()
			} else {
				applied, applyErr = out.Applied, out.Error
				// refresh service list after apply
				m.call(ctx, n, http.MethodGet, "/v1/status", nil, &st, 6*time.Second)
			}
		}
	}
	m.updateCoreStatuses(ctx, n, &st, applyErr)
	status := "online"
	if applyErr != "" {
		status = "error"
	}
	m.S.UpdateNodeHealth(ctx, n.ID, store.NodeHealthUpdate{Status: status, Error: applyErr, AgentVersion: st.AgentVersion, XrayVersion: st.XrayVersion,
		PublicIP: st.PublicIP, AppliedRevision: applied, Health: st, Seen: true})
	res.Applied = applied
	res.Error = applyErr
	if len(st.IPs) > 0 {
		obs := make([]store.IPObservation, 0, len(st.IPs))
		for _, o := range st.IPs {
			obs = append(obs, store.IPObservation{LocalIP: o.LocalIP, Present: o.Present, Egress: o.Egress, Error: o.Error})
		}
		m.S.RecordIPObservations(ctx, n.ID, obs)
	}
	if applyErr == "" && applied > 0 {
		// releases the node has applied: the IP returns to the pool
		m.S.CompleteIPReleases(ctx, n.ID, applied)
	}
	m.collectUsage(ctx, n)
	go m.geo(context.Background(), n, st.PublicIP)
	return res
}

func (m *Manager) updateCoreStatuses(ctx context.Context, n *store.Node, st *contract.Status, applyErr string) {
	cores, err := m.S.ListCores(ctx, "")
	if err != nil {
		return
	}
	svcByCore := map[int64]contract.ServiceStatus{}
	for _, s := range st.Services {
		for _, c := range s.CoreIDs {
			svcByCore[c] = s
		}
	}
	// an agent without ip-cores (< v1.2.0) serves every IKEv2/XAuth/L2TP
	// core of a kind through one connection (the first core, with the
	// union of the users): the other cores of that kind share its status
	legacy := !protocols.NodeHasFeature(n, protocols.FeatureIPCores)
	svcByProto := map[string]contract.ServiceStatus{}
	if legacy {
		for _, c := range cores {
			if s, ok := svcByCore[c.ID]; ok && isIPsec(c.Protocol) {
				if _, seen := svcByProto[c.Protocol]; !seen {
					svcByProto[c.Protocol] = s
				}
			}
		}
	}
	for _, c := range cores {
		for _, cn := range c.Nodes {
			if cn.NodeID != n.ID {
				continue
			}
			s, ok := svcByCore[c.ID]
			if !ok && legacy && isIPsec(c.Protocol) {
				s, ok = svcByProto[c.Protocol]
			}
			switch {
			case ok && s.Running && s.Error == "":
				m.S.SetCoreNodeStatus(ctx, c.ID, n.ID, "running", "")
			case ok && s.Running && strings.HasPrefix(s.Error, "certificate: "):
				// v1.6.0: the service runs; a certificate message concerns
				// the inbounds it names (xray: "TAG: ..."), and an order in
				// progress is not a failure. Real, AWS hot-add (V-12): every
				// core of the node showed "error" for ~10 s while Let's
				// Encrypt issued the certificate of one TLS inbound.
				st, msg := certCoreStatus(c, s.Error)
				m.S.SetCoreNodeStatus(ctx, c.ID, n.ID, st, msg)
			case ok:
				m.S.SetCoreNodeStatus(ctx, c.ID, n.ID, "error", firstNonEmpty(s.Error, "سرویس اجرا نمی‌شود"))
			case applyErr != "":
				m.S.SetCoreNodeStatus(ctx, c.ID, n.ID, "error", applyErr)
			default:
				m.S.SetCoreNodeStatus(ctx, c.ID, n.ID, "pending", "در انتظار اعمال روی نود")
			}
		}
	}
}

var certTagRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,48}$`)

// certCoreStatus: the status of core c on a running service whose error is
// a certificate message ("certificate: a7-x: ...; a7-y: ..." for xray, one
// message for hysteria2): "running" with the message while the order is in
// progress, "error" once it failed, "running" without a message when no
// part names one of c's inbounds.
func certCoreStatus(c *store.Core, svcErr string) (string, string) {
	body := strings.TrimPrefix(svcErr, "certificate: ")
	var mine []string
	if c.Protocol == contract.ProtoXray {
		tags := map[string]bool{}
		for _, ib := range c.Inbounds {
			tags[ib.Tag] = true
		}
		seen := map[string]bool{}
		// parts are "TAG: message"; a message may itself contain "; "
		var parts []string
		for _, p := range strings.Split(body, "; ") {
			if tag, _, ok := strings.Cut(p, ": "); ok && certTagRe.MatchString(tag) || len(parts) == 0 {
				parts = append(parts, p)
			} else {
				parts[len(parts)-1] += "; " + p
			}
		}
		for _, part := range parts {
			tag, _, ok := strings.Cut(part, ": ")
			if ok && tags[tag] && !seen[part] {
				seen[part] = true
				mine = append(mine, part)
			}
		}
	} else {
		mine = []string{body}
	}
	if len(mine) == 0 {
		return "running", ""
	}
	msg := "certificate: " + strings.Join(mine, "; ")
	for _, p := range mine {
		if !strings.Contains(p, "(in progress;") {
			return "error", msg
		}
	}
	return "running", msg
}

func isIPsec(p string) bool {
	return p == contract.ProtoIKEv2 || p == contract.ProtoIPsec || p == contract.ProtoL2TP
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func (m *Manager) collectUsage(ctx context.Context, n *store.Node) {
	fresh, err := m.S.GetNode(ctx, n.ID)
	if err != nil {
		return
	}
	var u contract.UsageResponse
	if err := m.call(ctx, n, http.MethodPost, "/v1/usage", contract.UsageRequest{AckSeq: fresh.LastUsageSeq, AckEpoch: fresh.UsageEpoch}, &u, 20*time.Second); err != nil {
		m.Log.Warn("usage", "node", n.Name, "err", err)
		return
	}
	// a panel restored from an older backup: charge the usage the panel the
	// backup came from had already collected (and the journal has dropped)
	if u.Epoch == fresh.UsageEpoch && u.AckedSeq > fresh.LastUsageSeq && len(u.GapCum) > 0 {
		rr, err := m.S.ReconcileUsageGap(ctx, n.ID, u.Epoch, u.AckedSeq, u.GapCum, u.Batches)
		if err != nil {
			m.Log.Error("usage gap", "node", n.Name, "err", err)
			return
		}
		if rr.Users > 0 {
			m.Log.Warn("usage collected by another panel instance after this panel's backup charged", "node", n.Name, "users", rr.Users, "bytes", rr.Bytes)
			m.S.Audit(ctx, "system", "usage_reconciled", n.Name, fmt.Sprintf("restore gap seq %d..%d: %d users, %d bytes", fresh.LastUsageSeq, u.AckedSeq, rr.Users, rr.Bytes), "")
		}
		if len(rr.ChangedUsers) > 0 {
			m.S.BumpRevisions(ctx, nil)
			m.cutOff(ctx, rr.ChangedUsers)
		}
	}
	// counters first: if a backup is taken between the two writes, the
	// saved counter is ahead of the charged batches, so a restore of that
	// backup can only undercharge (never charge a batch twice)
	if u.Counters != nil {
		if err := m.S.SaveCounters(ctx, n.ID, u.Epoch, u.Counters); err != nil {
			m.Log.Error("counters", "node", n.Name, "err", err)
		}
		// leases of deleted users: their policy rows went with them, so no
		// pass removes the lease — the node kept it (journal, kernel quota
		// object, top-up requests) for good (real node, session 16)
		ids := make([]int64, 0, len(u.Counters))
		for uid := range u.Counters {
			ids = append(ids, uid)
		}
		if gone, err := m.S.MissingUsers(ctx, ids); err == nil && len(gone) > 0 {
			sort.Slice(gone, func(i, j int) bool { return gone[i] < gone[j] })
			m.Log.Info("removing leases of deleted users", "node", n.Name, "users", gone)
			m.sendPolicy(ctx, n, &contract.Policy{Epoch: u.Epoch, Remove: gone, SpeedRemove: gone})
		}
	}
	if len(u.Batches) > 0 || u.Epoch != fresh.UsageEpoch {
		res, err := m.S.IngestUsageCum(ctx, n.ID, u.Epoch, u.Batches, u.BatchCum)
		if err != nil {
			m.Log.Error("ingest", "node", n.Name, "err", err)
			return
		}
		if len(res.ChangedUsers) > 0 {
			m.S.BumpRevisions(ctx, nil)
			m.cutOff(ctx, res.ChangedUsers)
			m.Trigger()
		}
	}
	if _, err := m.S.SyncSessions(ctx, n.ID, u.Sessions); err != nil {
		m.Log.Error("sessions", "node", n.Name, "err", err)
	}
	m.checkSpeedShare(ctx)
}

// checkSpeedShare re-renders node states when a shared speed limit must be
// split differently: a limited user connected to or left a node. Only the
// shaper rates change on the nodes (xray's routing depends on which users
// are limited, not on their rates), so this never restarts a data plane.
func (m *Manager) checkSpeedShare(ctx context.Context) {
	shared, err := m.S.SharedSpeedUsers(ctx)
	if err != nil {
		return
	}
	if len(shared) == 0 {
		m.mu.Lock()
		m.speedKey = ""
		m.mu.Unlock()
		return
	}
	all, err := m.S.SpeedLimits(ctx)
	if err != nil {
		return
	}
	limits := map[int64]int{}
	for uid := range shared {
		limits[uid] = all[uid]
	}
	active, err := protocols.SpeedActiveNodes(ctx, m.S)
	if err != nil {
		return
	}
	key := protocols.SpeedShareKey(limits, active)
	m.mu.Lock()
	changed := key != m.speedKey
	m.speedKey = key
	m.mu.Unlock()
	if changed {
		m.S.BumpRevisions(ctx, nil)
		m.Trigger()
	}
}

// cutOff terminates live sessions of users who lost access (quota/expiry/disable)
// on every node, in addition to removing them from the rendered state.
// cutOff disconnects users who just lost access (quota, expiry) on every
// node. The new state (without them) is pushed to all nodes first and only
// then are their sessions killed: found on a real 2-node setup, kicking
// first let clients reconnect before the state removed them, and xray's
// user removal does not close those reconnected sessions.
func (m *Manager) cutOff(ctx context.Context, users []int64) {
	var gone []int64
	for _, uid := range users {
		if u, err := m.S.GetUser(ctx, uid); err == nil && !store.Allowed(u.Status) {
			gone = append(gone, uid)
		}
	}
	m.revoke(ctx, gone)
}

// Revoke applies an admin change that removes or replaces users' access
// (disable, delete, link reset, bulk status) on every node, in the
// background: new state first, then the kick. It must not use the HTTP
// request context: that is cancelled when the response is written, and the
// kick then never reached the nodes (sessions of a disabled user kept
// running on both nodes of a real setup).
func (m *Manager) Revoke(uids ...int64) {
	if len(uids) == 0 {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		m.S.BumpRevisions(ctx, nil)
		m.revoke(ctx, uids)
		m.Trigger()
	}()
}

// RevokeOnNode takes users off some IPs/cores of one node (IP access
// changed, IP released): the node's new state is pushed at once. A v1.2.0
// agent (FeatureIPCores) ends at that apply exactly the sessions on the
// cores the users lost and keeps their other sessions (IPs, cores, nodes);
// an older agent cannot scope it, so the users' sessions on that node are
// kicked (they reconnect on what they still may use). Other nodes are
// untouched.
func (m *Manager) RevokeOnNode(nodeID int64, uids ...int64) {
	if len(uids) == 0 {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		t0 := time.Now()
		n, err := m.S.GetNode(ctx, nodeID)
		if err != nil || !n.Enrolled || n.Status == "offline" {
			return
		}
		if err := m.pushState(ctx, nodeID); err != nil {
			m.Log.Warn("scoped revoke: state push", "node", n.Name, "err", err)
		}
		if !nodeFeature(n, contract.FeatureIPCores) {
			for _, uid := range uids {
				m.call(ctx, n, http.MethodPost, "/v1/kick", contract.KickRequest{UserID: uid}, nil, 10*time.Second)
			}
		}
		m.Log.Info("scoped revoke applied", "node", n.Name, "users", len(uids), "ms", time.Since(t0).Milliseconds())
		m.Trigger()
	}()
}

// nodeFeature reports whether a node's agent announced a capability.
func nodeFeature(n *store.Node, f string) bool {
	var h struct {
		Features []string `json:"features"`
	}
	if json.Unmarshal(n.Health, &h) != nil {
		return false
	}
	for _, x := range h.Features {
		if x == f {
			return true
		}
	}
	return false
}

// revoke pushes the current state to every live node, then kicks the users.
func (m *Manager) revoke(ctx context.Context, gone []int64) {
	if len(gone) == 0 {
		return
	}
	ns, _ := m.S.ListNodes(ctx)
	var live []*store.Node
	var wg sync.WaitGroup
	for _, n := range ns {
		if n.Enrolled && n.Status != "offline" {
			live = append(live, n)
			wg.Add(1)
			go func(n *store.Node) {
				defer wg.Done()
				if err := m.pushState(ctx, n.ID); err != nil {
					m.Log.Warn("cut-off: state push", "node", n.Name, "err", err)
				}
			}(n)
		}
	}
	wg.Wait()
	// Kick the users seen connected (per node, nodes in parallel). The state
	// push already removed every revoked user's credentials; the agent ends
	// open connections of users leaving xray at the apply and any remaining
	// session of a user it no longer serves at its next collection, so users
	// without a known session need no call. Real test (rc.13): deleting 5000
	// users made 10,000 sequential kick calls (~130 ms each, ~11 min per node).
	kick := revokeKicks(gone, m.activeSessions(ctx))
	for _, n := range live {
		uids := append(kick[n.ID], kick[0]...)
		if len(uids) == 0 {
			continue
		}
		wg.Add(1)
		go func(n *store.Node, uids []int64) {
			defer wg.Done()
			for _, uid := range uids {
				m.call(ctx, n, http.MethodPost, "/v1/kick", contract.KickRequest{UserID: uid}, nil, 10*time.Second)
			}
		}(n, uids)
	}
	wg.Wait()
}

// activeSessions returns the open sessions, nil when they cannot be read.
func (m *Manager) activeSessions(ctx context.Context) []store.ActiveSession {
	ss, err := m.S.ActiveSessions(ctx, 0)
	if err != nil {
		return nil
	}
	return ss
}

// revokeKicks returns, per node, the revoked users with an open session
// there. Without session data (nil) every revoked user is kicked everywhere
// (the safe fallback), keyed by node 0.
func revokeKicks(gone []int64, sessions []store.ActiveSession) map[int64][]int64 {
	out := map[int64][]int64{}
	want := map[int64]bool{}
	for _, uid := range gone {
		want[uid] = true
	}
	seen := map[[2]int64]bool{}
	for _, s := range sessions {
		k := [2]int64{s.NodeID, s.UserID}
		if want[s.UserID] && !seen[k] {
			seen[k] = true
			out[s.NodeID] = append(out[s.NodeID], s.UserID)
		}
	}
	for _, uids := range out {
		sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
	}
	if sessions == nil {
		out[0] = append([]int64(nil), gone...)
	}
	return out
}

// pushState renders the node's desired state and applies it (no status
// polling or usage collection; the regular cycle does that).
func (m *Manager) pushState(ctx context.Context, nodeID int64) error {
	n, err := m.S.GetNode(ctx, nodeID)
	if err != nil {
		return err
	}
	env := protocols.Env{}
	if m.Env != nil {
		env = m.Env()
	}
	sn, err := protocols.LoadSnapshot(ctx, m.S, env)
	if err != nil {
		return err
	}
	rev := n.DesiredRevision
	if rev == 0 {
		rev = 1
	}
	var out struct {
		Applied int64  `json:"applied_revision"`
		Error   string `json:"error"`
	}
	return m.call(ctx, n, http.MethodPut, "/v1/state", sn.BuildNodeState(n.ID, rev), &out, 90*time.Second)
}

// KickUser terminates all sessions of a user right away, without pushing
// the state first. Admin changes must use Revoke instead.
func (m *Manager) KickUser(ctx context.Context, uid int64) {
	ns, _ := m.S.ListNodes(ctx)
	for _, n := range ns {
		if n.Enrolled && n.Status != "offline" {
			m.call(ctx, n, http.MethodPost, "/v1/kick", contract.KickRequest{UserID: uid}, nil, 10*time.Second)
		}
	}
}

// KickSession ends one live session (protocol + device key) of a user on
// one node.
func (m *Manager) KickSession(ctx context.Context, nodeID, uid int64, proto, deviceKey string) {
	n, err := m.S.GetNode(ctx, nodeID)
	if err != nil || !n.Enrolled || n.Status == "offline" {
		return
	}
	m.call(ctx, n, http.MethodPost, "/v1/kick", contract.KickRequest{UserID: uid, Protocol: proto, DeviceKey: deviceKey}, nil, 10*time.Second)
}

// DevicePlan decides which sessions exceed a user's device limit. Sessions
// are grouped into devices by source IP (PPP: by session); the oldest devices
// keep access and the newest ones are rejected.
func DevicePlan(sessions []store.ActiveSession, limit int) []store.ActiveSession {
	if limit <= 0 {
		return nil
	}
	type dev struct {
		key   string
		first int64
		sess  []store.ActiveSession
	}
	byKey := map[string]*dev{}
	for _, s := range sessions {
		// same identity as the nodes' local admission (contract.DeviceIdentity):
		// one source IP is one device across protocols and nodes
		k := contract.DeviceIdentity(s.Protocol, s.DeviceKey, s.RemoteIP)
		d := byKey[k]
		if d == nil {
			d = &dev{key: k, first: s.StartedAt}
			byKey[k] = d
		}
		if s.StartedAt < d.first {
			d.first = s.StartedAt
		}
		d.sess = append(d.sess, s)
	}
	devs := make([]*dev, 0, len(byKey))
	for _, d := range byKey {
		devs = append(devs, d)
	}
	sort.Slice(devs, func(i, j int) bool {
		if devs[i].first != devs[j].first {
			return devs[i].first < devs[j].first
		}
		return devs[i].key < devs[j].key
	})
	var reject []store.ActiveSession
	for i, d := range devs {
		if i >= limit {
			reject = append(reject, d.sess...)
		}
	}
	return reject
}

func (m *Manager) enforceDevices(ctx context.Context) {
	all, err := m.S.ActiveSessions(ctx, 0)
	if err != nil || len(all) == 0 {
		return
	}
	byUser := map[int64][]store.ActiveSession{}
	for _, s := range all {
		byUser[s.UserID] = append(byUser[s.UserID], s)
	}
	nodes := map[int64]*store.Node{}
	ns, _ := m.S.ListNodes(ctx)
	for _, n := range ns {
		nodes[n.ID] = n
	}
	for uid, ss := range byUser {
		u, err := m.S.GetUser(ctx, uid)
		if err != nil || u.DeviceLimit <= 0 {
			continue
		}
		for _, s := range DevicePlan(ss, u.DeviceLimit) {
			n := nodes[s.NodeID]
			if n == nil {
				continue
			}
			m.Log.Info("device limit: rejecting session", "user", u.Username, "protocol", s.Protocol, "device", s.DeviceKey)
			if err := m.call(ctx, n, http.MethodPost, "/v1/kick", contract.KickRequest{UserID: uid, Protocol: s.Protocol, DeviceKey: s.DeviceKey}, nil, 10*time.Second); err != nil {
				m.Log.Warn("device limit: kick failed; retried next cycle", "node", n.Name, "err", err)
				continue // not marked: the session is still counted and retried
			}
			m.S.MarkSessionRejected(ctx, s.ID)
			m.S.Audit(ctx, "system", "device_limit", u.Username, fmt.Sprintf("%s %s %s", n.Name, s.Protocol, s.RemoteIP), "")
		}
	}
}

// Ping asks a node to measure TCP latency to target.
func (m *Manager) Ping(ctx context.Context, n *store.Node, target string) (*contract.PingResult, error) {
	var r contract.PingResult
	err := m.call(ctx, n, http.MethodGet, "/v1/ping?target="+url.QueryEscape(target), nil, &r, 8*time.Second)
	return &r, err
}

func (m *Manager) geo(ctx context.Context, n *store.Node, ip string) {
	if ip == "" || m.GeoURL == "" || m.S.Setting(ctx, store.SetGeoIP) != "1" {
		return
	}
	if p := net.ParseIP(ip); p == nil || p.IsPrivate() || p.IsLoopback() {
		// node reports a private source address (NAT); fall back to its configured address
		if addrs, err := net.DefaultResolver.LookupIPAddr(ctx, n.Address); err == nil && len(addrs) > 0 {
			ip = addrs[0].IP.String()
		} else if net.ParseIP(n.Address) != nil {
			ip = n.Address
		} else {
			return
		}
	}
	m.mu.Lock()
	if m.geoDone[n.ID] == ip {
		m.mu.Unlock()
		return
	}
	m.geoDone[n.ID] = ip
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, m.GeoURL+url.PathEscape(ip), nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		m.mu.Lock()
		delete(m.geoDone, n.ID)
		m.mu.Unlock()
		return
	}
	defer resp.Body.Close()
	var g struct {
		Success     bool   `json:"success"`
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
		Connection  struct {
			ISP string `json:"isp"`
			Org string `json:"org"`
		} `json:"connection"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&g) == nil && g.Success {
		m.S.SetNodeGeo(ctx, n.ID, g.Country, g.CountryCode, firstNonEmpty(g.Connection.ISP, g.Connection.Org))
	}
}

// ---- install commands ----

// PanelURL returns the public base URL of the panel.
func PanelURL(s *store.Store, ctx context.Context) string {
	d := s.Setting(ctx, store.SetPanelDomain)
	if d == "" {
		d = s.Setting(ctx, store.SetPanelPublicIP)
	}
	p := s.Setting(ctx, store.SetPanelPort)
	if p == "" || p == "443" {
		return "https://" + d
	}
	return "https://" + net.JoinHostPort(d, p)
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// InstallCommand builds the checksum-pinned one-line node installer.
// The token is passed in the installer's environment, not on its command
// line: during the installation (minutes of apt) any local user could read
// it from /proc/*/cmdline and enrol first (security review).
func InstallCommand(panelURL, token string, port int) string {
	return pinnedScriptEnv("install-node.sh", version.NodeInstallerSHA256, "VASLID_ENROLL_TOKEN="+shellQuote(token)+" ",
		fmt.Sprintf("--panel %s --port %d --version %s", shellQuote(panelURL), port, shellQuote(version.Version)))
}

// UpdateCommand builds the node updater one-liner (same release as the panel).
func UpdateCommand() string {
	return pinnedScript("update-node.sh", version.NodeUpdaterSHA256, "--version "+shellQuote(version.Version))
}

func pinnedScript(asset, sha, args string) string { return pinnedScriptEnv(asset, sha, "", args) }

func pinnedScriptEnv(asset, sha, env, args string) string {
	u := version.ReleaseAssetURL(asset)
	if sha == "" {
		// Development build: there is no release checksum to pin.
		return fmt.Sprintf("( echo 'Vaslid: development build - no pinned release checksum; install a published release of the panel first' >&2; exit 1 ) # %s %s", u, args)
	}
	return fmt.Sprintf(`( f=$(mktemp) || exit 1; if ! curl -fsSL --proto '=https' --tlsv1.2 %s -o "$f"; then echo 'Vaslid: could not download %s' >&2; r=1; elif ! echo "%s  $f" | sha256sum -c - >/dev/null 2>&1; then echo 'Vaslid: %s checksum mismatch - not running it' >&2; r=1; else %sbash "$f" %s; r=$?; fi; rm -f "$f"; exit $r )`,
		shellQuote(u), asset, sha, asset, env, args)
}

// AgentUpdate asks the node's agent to run the published update-node.sh of
// the panel's release (checksum pinned), over mTLS — no SSH needed.
func (m *Manager) AgentUpdate(ctx context.Context, n *store.Node) error {
	if version.NodeUpdaterSHA256 == "" {
		return errors.New("development build: no published updater to pin")
	}
	body := map[string]string{"url": version.ReleaseAssetURL("update-node.sh"), "sha256": version.NodeUpdaterSHA256, "version": version.Version}
	return m.call(ctx, n, http.MethodPost, "/v1/update", body, nil, 90*time.Second)
}

// AgentUpdateLog returns the state and log of the last agent-run update.
func (m *Manager) AgentUpdateLog(ctx context.Context, n *store.Node) (map[string]string, error) {
	out := map[string]string{}
	err := m.call(ctx, n, http.MethodGet, "/v1/update", nil, &out, 15*time.Second)
	return out, err
}

type clientKey struct{}

// RotateCert replaces a node's mTLS certificate without downtime: the agent
// makes a new key and CSR, the panel signs it and pins it next to the current
// one, the agent installs and serves it, the panel connects pinned to the new
// certificate only, and then the old one is no longer accepted.
func (m *Manager) RotateCert(ctx context.Context, n *store.Node) error {
	var r struct {
		CSR string `json:"csr"`
	}
	if err := m.call(ctx, n, http.MethodPost, "/v1/cert/csr", map[string]string{}, &r, 20*time.Second); err != nil {
		return fmt.Errorf("csr: %w", err)
	}
	certPEM, err := m.CA.SignNode(r.CSR, n.ID)
	if err != nil {
		return err
	}
	if err := m.S.SetNodeNextCert(ctx, n.ID, certPEM); err != nil {
		return err
	}
	if err := m.call(ctx, n, http.MethodPost, "/v1/cert/install", map[string]string{"cert_pem": certPEM}, nil, 20*time.Second); err != nil {
		return fmt.Errorf("install: %w", err)
	}
	fp := certs.FingerprintHex(certPEM)
	only := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil,
		TLSClientConfig: m.CA.ClientTLS(n.ID, func() ([]string, error) { return []string{fp}, nil })}}
	defer only.CloseIdleConnections()
	var st contract.Status
	if err := m.call(context.WithValue(ctx, clientKey{}, only), n, http.MethodGet, "/v1/status", nil, &st, 15*time.Second); err != nil {
		return fmt.Errorf("node does not serve the new certificate: %w", err)
	}
	if err := m.S.PromoteNodeCert(ctx, n.ID); err != nil {
		return err
	}
	m.Forget(n.ID)
	m.Log.Info("node certificate rotated", "node", n.Name)
	return nil
}

// renewCerts rotates certificates that expire within certs.RenewBefore.
func (m *Manager) renewCerts(ctx context.Context) {
	ns, err := m.S.ListNodes(ctx)
	if err != nil {
		return
	}
	for _, n := range ns {
		if n.CertNotAfter == 0 || n.Status != "online" || time.Until(time.Unix(n.CertNotAfter, 0)) > certs.RenewBefore {
			continue
		}
		if err := m.RotateCert(ctx, n); err != nil {
			m.Log.Warn("certificate renewal", "node", n.Name, "err", err)
		}
	}
}

// DiscoverIPs asks the agent for the node's local IPv4 addresses (and, on
// AWS, the public IP associated with each one, from the instance metadata).
func (m *Manager) DiscoverIPs(ctx context.Context, n *store.Node) (*contract.DiscoverResponse, error) {
	var out contract.DiscoverResponse
	if err := m.call(ctx, n, http.MethodGet, "/v1/ips", nil, &out, 20*time.Second); err != nil {
		return nil, err
	}
	return &out, nil
}

// XrayInfo reads the node's Xray version state (feature xray_manager).
func (m *Manager) XrayInfo(ctx context.Context, n *store.Node) (*contract.XrayManagerState, error) {
	var out contract.XrayManagerState
	if err := m.call(ctx, n, http.MethodGet, "/v1/xray", nil, &out, 30*time.Second); err != nil {
		return nil, err
	}
	return &out, nil
}

// XrayInstall switches the node to an official Xray release ("bundled" =
// the build of the node's release). The agent downloads, verifies, tests,
// switches and smoke-tests, and switches back by itself on failure.
func (m *Manager) XrayInstall(ctx context.Context, n *store.Node, version, by string) (*contract.XrayManagerState, error) {
	var out contract.XrayManagerState
	if err := m.call(ctx, n, http.MethodPost, "/v1/xray/install", map[string]string{"version": version, "by": by}, &out, 6*time.Minute); err != nil {
		return nil, err
	}
	return &out, nil
}

// XrayRollback switches the node back to its previous Xray version.
func (m *Manager) XrayRollback(ctx context.Context, n *store.Node, by string) (*contract.XrayManagerState, error) {
	var out contract.XrayManagerState
	if err := m.call(ctx, n, http.MethodPost, "/v1/xray/rollback", map[string]string{"by": by}, &out, 6*time.Minute); err != nil {
		return nil, err
	}
	return &out, nil
}

// ConfigureIP asks the agent to add an address assigned at the provider
// to the node's OS (v1.6.0, feature configure_ip).
func (m *Manager) ConfigureIP(ctx context.Context, n *store.Node, local string) (map[string]any, error) {
	var out map[string]any
	if err := m.call(ctx, n, http.MethodPost, "/v1/ips/configure", map[string]string{"local_ip": local}, &out, 30*time.Second); err != nil {
		return nil, err
	}
	return out, nil
}

// syncL2TPHosts creates the per-IP L2TP hosts of a node whose agent now
// serves L2TP on dedicated addresses (upgrade from v1.0.1, where owners
// dialed L2TP on the main address). Like every automatic host they are
// Ungrouped until the admin grants them.
func (m *Manager) syncL2TPHosts(ctx context.Context, nodeID int64) {
	ips, err := m.S.ListNodeIPs(ctx, nodeID)
	if err != nil || len(ips) == 0 {
		return
	}
	cores, err := m.S.ListCores(ctx, contract.ProtoL2TP)
	if err != nil {
		return
	}
	var ids []int64
	for _, c := range cores {
		for _, cn := range c.Nodes {
			if cn.NodeID == nodeID {
				ids = append(ids, c.ID)
			}
		}
	}
	if len(ids) > 0 {
		if res, err := protocols.SyncAutoHosts(ctx, m.S, ids, true); err == nil && res.Created > 0 {
			m.Log.Info("automatic L2TP hosts for dedicated IPs", "node", nodeID, "created", res.Created)
		}
	}
}

// rerenderAfterUpdate: the node states are rendered by the panel; after a
// panel update (another version than the one that rendered them last) every
// node gets a fresh state, so render fixes of the new version apply without
// waiting for a configuration change (found: the Shadowsocks UDP ingress fix
// stayed unapplied on a node at its desired revision).
func (m *Manager) rerenderAfterUpdate(ctx context.Context) {
	if m.S.Setting(ctx, store.SetStateRenderer) == version.Version {
		return
	}
	m.S.BumpRevisions(ctx, nil)
	if err := m.S.SetSetting(ctx, store.SetStateRenderer, version.Version); err != nil {
		m.Log.Warn("state renderer version", "err", err)
	}
}
