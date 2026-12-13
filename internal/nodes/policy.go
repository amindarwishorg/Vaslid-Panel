package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Byte leases and demand-based shared speed shares, panel side. Design and
// bounds: docs/engineering-decisions.md ("Byte leases ...").

const (
	// leaseIdleRate is the weight (bytes/s) of a node where the user is idle,
	// so an idle node still holds a small part of the remaining quota.
	leaseIdleRate = 64 << 10
	// leaseRefresh: a node's ceiling is refreshed when less than this share
	// of its lease is left (avoids a push every cycle for busy users).
	leaseRefresh = 0.5
	// leaseRaiseSecs: a ceiling is raised as well when what is left lasts
	// less than this at the node's rate (the agent asks at 3 s; a top-up
	// took 0.6–1.8 s between the real test nodes).
	leaseRaiseSecs = 6
	// speedSaturated: a node using this share of its speed allocation wants
	// more. Real test (rc.5): TCP behind a 2 Mbit/s policer over a real path
	// reached only ~65 % of the share, so with 85 % the shares never grew and
	// the user stayed at the floor (1.3 of 40 Mbit/s).
	speedSaturated = 0.6
	// leaseRecent / leaseRecentRate: a node where the user had traffic in
	// the last leaseRecent seconds weighs at least leaseRecentRate and counts
	// as active. v1.3.0 (byte lease v2): 30 s instead of 15 minutes. With 15
	// minutes a node the user had left kept a large share of the rest, and the
	// user was cut early on the node in use (known gap 56). Pauses shorter
	// than the window keep the split; after it the idle node is lowered to
	// its seed (confirmed with its counter first) and the node in use is
	// raised, and a node that runs low asks at once (agent GET /v1/wait).
	leaseRecent     = 30
	leaseRecentRate = 4 << 20
	// leaseIdleCap: while the user is active on some node, a node where it is
	// idle (no traffic now or recently) holds at most this much of the rest;
	// the active nodes share everything else. Real node (v1.1.0-rc.2, two
	// nodes, user active on one): the idle node's proportional slice (≈ 2.5 %
	// of the rest at 20 Mbit/s) was still unused when the active node's lease
	// ran out, so the user was cut 1.3–1.5 MiB before the end of a 100 MiB
	// quota. The idle node keeps enough to start a session there.
	// v1.3.0: 32 MiB instead of 1 MiB. A top-up (agent asks, panel
	// collects that node and pushes both phases) took 0.6–1.8 s between the
	// real test nodes; 1 MiB lasts 0.08 s at 100 Mbit/s, so the first
	// connection on a node the user had moved to was cut. With the agent
	// asking when less than 3 s are left at its rate (leaseAskWindow), 32 MiB
	// (2.7 s at 100 Mbit/s) was still cut in 2 of 4 real switches at 100
	// Mbit/s and 3 of 4 unlimited (rc.2): the AWS test node took its first
	// 34 MiB in 0.5 s (≈ 550 Mbit/s), the panel raised it 0.8 s later, but
	// the connection was already cut (client back after 1–5 s). 128 MiB lasts
	// 10 s at 100 Mbit/s and ~2 s at 550 Mbit/s. A larger seed changes no
	// bound: Σ leases ≤ remaining holds, and the cap shrinks with the rest
	// (remaining / 2·online nodes), so near the end of a quota the seeds are
	// small again and the node in use asks for the rest.
	leaseIdleCap = 128 << 20
	// leaseEndGame: below this rest the seeds go to the node in use
	// (computePolicy): 2 s at 1 Gbit/s, enough for one last top-up.
	leaseEndGame = 2 * leaseIdleCap
	// leaseEndSeed: in the last leaseEndGame an idle node still holds this
	// much (at most remaining / 2·online). With no seed at all the agent
	// holds the user there — out of every data plane — so a connection to
	// that node is refused, no session is reported, nothing asks the panel
	// and the user can only use the node it used last (real test panel,
	// v1.4.0-dev.250: IKEv2 with 100 MiB left refused on an idle node).
	// The seed lets the connection in; its session then is demand.
	leaseEndSeed = 2 << 20
)

// policyNow is the clock of the lease computation (tests replace it).
var policyNow = func() int64 { return time.Now().Unix() }

// polNode is a node as the policy computation sees it.
type polNode struct {
	ID     int64
	Ratio  float64
	Epoch  string
	Online bool // reachable now (can receive a new policy)
	// Asked: users that asked this node's agent for a top-up; their ceiling
	// is raised whenever more is available (no refresh hysteresis)
	Asked map[int64]bool
}

// polKey identifies a (node, user) row.
type polKey struct{ node, user int64 }

// policyPlan is what one pass wants to send to the nodes.
type policyPlan map[int64]*contract.Policy

func (p policyPlan) node(n polNode) *contract.Policy {
	if p[n.ID] == nil {
		p[n.ID] = &contract.Policy{Epoch: n.Epoch, ByteLimits: map[int64]int64{}, SpeedMbps: map[int64]int{}}
	}
	return p[n.ID]
}

// computePolicy returns the changes to push in one pass. Pass 1 only lowers
// (byte ceilings that shrink, speed shares that shrink, removals); pass 2
// only raises, with every cap computed from the confirmed values of the other
// nodes — so the confirmed totals never exceed a user's remaining quota or
// speed cap, even while some pushes fail.
func computePolicy(nodes []polNode, users []store.QuotaUser, rows map[polKey]*store.PolicyRow, active map[int64]map[int64]bool, raise bool) policyPlan {
	plan := policyPlan{}
	row := func(n, u int64) *store.PolicyRow {
		if r := rows[polKey{n, u}]; r != nil {
			return r
		}
		return &store.PolicyRow{NodeID: n, UserID: u, ByteLimit: -1}
	}
	limited := map[int64]bool{}
	for _, u := range users {
		if u.DataLimit > 0 {
			limited[u.ID] = true
		}
	}
	for _, u := range users {
		// ---- byte leases ----
		if u.DataLimit > 0 {
			// v1.4.0 (W-09): demand from the user's sessions. A node the
			// user has just moved to holds no traffic while its lease is
			// exhausted (the kernel quota drops the packets, the session
			// stays), so with "traffic now or recently" alone it never
			// became active: in the last leaseEndGame (no seeds then) it stayed
			// at zero while the node the user had left kept the rest — a cut
			// with up to 256 MiB left (lease simulation). With sessions
			// known, a node is in use when the user has a session or
			// traffic there; "recently" counts only when no session of the
			// user is known (old agents, protocols without sessions).
			sess := active[u.ID]
			recentOK := func(n int64) bool { return len(sess) == 0 || sess[n] }
			remaining := float64(u.DataLimit - u.UsedBytes)
			if !u.Allowed || remaining < 0 {
				remaining = 0
			}
			var sumW float64
			w := map[int64]float64{}
			maxW := float64(leaseIdleRate)
			for _, n := range nodes {
				if n.Ratio <= 0 {
					continue
				}
				r := row(n.ID, u.ID)
				wn := float64(r.Rate)*n.Ratio + leaseIdleRate
				// a node the user used recently keeps most of the rest even
				// while the user pauses: with equal idle weights every pause
				// split the rest evenly again, so near the end of the quota
				// each new download on the node in use was cut at 1/N of
				// what was left (real node, v1.0.2: five reconnects for the
				// last 200 MiB with two nodes)
				if (r.ActiveAt > 0 && policyNow()-r.ActiveAt < leaseRecent && recentOK(n.ID)) || sess[n.ID] {
					wn = math.Max(wn, leaseRecentRate)
				}
				w[n.ID] = wn
				maxW = math.Max(maxW, wn)
			}
			for _, n := range nodes {
				// a held node needs its share, if the user really uses it
				// (traffic now or recently): an idle node whose lease was
				// lowered to nothing reports the user as held as well, and
				// boosting it took half of the rest back every pass (real
				// node, v1.0.2)
				if r := row(n.ID, u.ID); r.Held && w[n.ID] > 0 && (r.Rate > 0 || sess[n.ID] || (r.ActiveAt > 0 && policyNow()-r.ActiveAt < leaseRecent && recentOK(n.ID))) {
					w[n.ID] = math.Max(w[n.ID], math.Max(maxW, 1<<20))
				}
				if n.Online {
					sumW += w[n.ID]
				}
			}
			// idle nodes while the user is active elsewhere: capped slice
			isActive := func(n polNode) bool {
				r := row(n.ID, u.ID)
				return r.Rate > 0 || sess[n.ID] || (r.ActiveAt > 0 && policyNow()-r.ActiveAt < leaseRecent && recentOK(n.ID))
			}
			idleCapped := map[int64]bool{}
			var activeW, idleTaken float64
			anyActive := false
			online := 0
			for _, n := range nodes {
				if n.Online && n.Ratio > 0 {
					online++
					if isActive(n) {
						anyActive = true
					}
				}
			}
			// nobody active now: the node used last (anchor) keeps the bulk,
			// the others their seed — the next download most likely starts
			// where the user was; another node asks for more at once
			if !anyActive {
				var anchor int64
				var at int64
				for _, n := range nodes {
					if r := row(n.ID, u.ID); n.Online && n.Ratio > 0 && r.ActiveAt > at {
						anchor, at = n.ID, r.ActiveAt
					}
				}
				if anchor != 0 {
					anyActive = true
					prev := isActive
					isActive = func(n polNode) bool { return n.ID == anchor || prev(n) }
				}
			}
			// the seed of an idle node shrinks with the rest, so seeds never
			// hold a large part of a small remainder
			idleCap := float64(leaseIdleCap)
			if online > 0 {
				idleCap = math.Min(idleCap, remaining/float64(2*online))
			}
			// end of the quota: idle nodes hold no seed, the node in use
			// gets all of the rest in one grant. Real nodes (rc.5, 500
			// Mbit/s, 1300 MiB): with seeds of remaining/(2·online) every
			// top-up left the node in use with ¾ of the rest, each top-up
			// took longer than that lasted, and the connection was cut 113
			// MiB before the quota (2 of 2 runs). A node switch inside the
			// last leaseEndGame starts with a small connection seed only:
			// the session it lets in is demand, and the panel raises then.
			if remaining < leaseEndGame {
				idleCap = math.Min(idleCap, leaseEndSeed)
			}
			if anyActive && remaining > 0 && sumW > 0 {
				for _, n := range nodes {
					if !n.Online || n.Ratio <= 0 {
						continue
					}
					if isActive(n) {
						activeW += w[n.ID]
						continue
					}
					idleCapped[n.ID] = true
					idleTaken += math.Min(remaining*w[n.ID]/sumW, idleCap)
				}
			}
			for _, n := range nodes {
				if !n.Online || n.Epoch == "" {
					continue
				}
				r := row(n.ID, u.ID)
				if n.Ratio <= 0 { // usage not charged on this node: no lease
					if r.ByteLimit >= 0 && !raise {
						plan.node(n).Remove = append(plan.node(n).Remove, u.ID)
					}
					continue
				}
				// outstanding leases of the other nodes (offline ones included:
				// they can still spend what they hold)
				var others float64
				for _, m := range nodes {
					if m.ID == n.ID {
						continue
					}
					if o := row(m.ID, u.ID); o.ByteLimit >= 0 && m.Ratio > 0 {
						others += math.Max(0, float64(o.ByteLimit-o.Cum)) * m.Ratio
					}
				}
				target := 0.0
				if remaining > 0 && sumW > 0 {
					target = remaining * w[n.ID] / sumW
					if idleCapped[n.ID] {
						target = math.Min(target, idleCap)
					} else if activeW > 0 {
						target = (remaining - idleTaken) * w[n.ID] / activeW
					}
				}
				grant := math.Max(0, math.Min(target, remaining-others))
				desired := r.Cum + int64(grant/n.Ratio)
				switch {
				case r.ByteLimit < 0 && raise:
					plan.node(n).ByteLimits[u.ID] = desired
				case r.ByteLimit >= 0 && desired < r.ByteLimit && !raise:
					plan.node(n).ByteLimits[u.ID] = desired
				case r.ByteLimit >= 0 && desired > r.ByteLimit && raise:
					left := float64(r.ByteLimit - r.Cum)
					// also when what is left lasts less than leaseRaiseSecs at
					// the node's rate: real nodes (rc.6, 500 Mbit/s) — the
					// node in use held almost all of the rest, so the seed
					// freed elsewhere passed the half rule only when ~2 s were
					// left, less than a top-up takes: cut 115 MiB early
					// and always for a user that asked (real nodes, rc.7: the
					// agent asked once at half of a 1172 MiB lease, the half
					// rule declined, the agent did not ask again and the
					// user was held and cut 115 MiB before the quota)
					if r.Held || n.Asked[u.ID] || left < leaseRefresh*float64(desired-r.Cum) || left < float64(r.Rate)*leaseRaiseSecs {
						plan.node(n).ByteLimits[u.ID] = desired
					}
				}
			}
		}
		// ---- shared speed ----
		if u.SharedSpeed && u.SpeedLimit > 0 {
			planSpeed(plan, nodes, u, row, active[u.ID], raise)
		}
	}
	// users that lost their data limit: drop the leases
	if !raise {
		for k, r := range rows {
			if r.ByteLimit >= 0 && !limited[k.user] {
				for _, n := range nodes {
					if n.ID == k.node && n.Online {
						plan.node(n).Remove = append(plan.node(n).Remove, k.user)
					}
				}
			}
			if r.Speed > 0 && !sharedLimited(users, k.user) {
				for _, n := range nodes {
					if n.ID == k.node && n.Online {
						plan.node(n).SpeedRemove = append(plan.node(n).SpeedRemove, k.user)
					}
				}
			}
		}
	}
	for id, p := range plan {
		if len(p.ByteLimits) == 0 && len(p.Remove) == 0 && len(p.SpeedMbps) == 0 && len(p.SpeedRemove) == 0 {
			delete(plan, id)
		}
		sort.Slice(p.Remove, func(i, j int) bool { return p.Remove[i] < p.Remove[j] })
		sort.Slice(p.SpeedRemove, func(i, j int) bool { return p.SpeedRemove[i] < p.SpeedRemove[j] })
	}
	return plan
}

// sharedLimited: uid has a speed limit shared across nodes (scope total).
func sharedLimited(users []store.QuotaUser, uid int64) bool {
	for _, u := range users {
		if u.ID == uid {
			return u.SpeedLimit > 0 && u.SharedSpeed
		}
	}
	return false
}

// speedFloor is the minimum share of a node where the user is (or may soon
// be) active: max(1 Mbit/s, 5 % of the cap).
func speedFloor(limit int) int {
	return max(1, int(math.Ceil(float64(limit)*0.05)))
}

// planSpeed distributes a shared cap by demand (max-min fair water-filling):
// the only node where the user is active asks for the whole cap; with
// several active nodes, a node using ≥ 60 % of its share asks for the whole
// cap and another asks for 1.25× its rate; nodes without traffic keep the
// floor.
func planSpeed(plan policyPlan, nodes []polNode, u store.QuotaUser, row func(n, u int64) *store.PolicyRow, sessions map[int64]bool, raise bool) {
	L := u.SpeedLimit
	floor := speedFloor(L)
	demand := map[int64]int{}
	var ids []int64
	// nodes where the user is active (traffic or a live session)
	activeN := 0
	for _, n := range nodes {
		if n.Online {
			if r := row(n.ID, u.ID); r.Rate > 0 || sessions[n.ID] {
				activeN++
			}
		}
	}
	for _, n := range nodes {
		if !n.Online {
			continue
		}
		r := row(n.ID, u.ID)
		rateMbps := float64(r.Rate) * 8 / 1e6
		cur := r.Speed
		if cur == 0 {
			cur = floor
		}
		d := floor
		switch {
		case activeN == 1 && (rateMbps > 0 || sessions[n.ID]):
			d = L // active on this node only: it gets the cap (minus the other floors)
		case rateMbps >= speedSaturated*float64(cur) && rateMbps > 0:
			d = L
		case rateMbps > 0 || sessions[n.ID]:
			d = max(floor, int(math.Ceil(rateMbps*1.25)))
		}
		demand[n.ID] = min(d, L)
		ids = append(ids, n.ID)
	}
	alloc := waterfill(L, demand, ids)
	for _, n := range nodes {
		if !n.Online {
			continue
		}
		r := row(n.ID, u.ID)
		want := alloc[n.ID]
		if want < 1 {
			want = 1
		}
		if !raise {
			if r.Speed > 0 && want < r.Speed {
				plan.node(n).SpeedMbps[u.ID] = want
			}
			continue
		}
		if r.Speed > 0 && want <= r.Speed {
			continue
		}
		// cap by what the other nodes have confirmed (offline ones included)
		others := 0
		for _, m := range nodes {
			if m.ID != n.ID {
				if o := row(m.ID, u.ID); o.Speed > 0 {
					others += o.Speed
				}
			}
		}
		if c := L - others; want > c {
			want = c
		}
		if want >= 1 && want != r.Speed {
			plan.node(n).SpeedMbps[u.ID] = want
		}
	}
}

// waterfill gives each node min(demand, fair share of what is left).
func waterfill(total int, demand map[int64]int, ids []int64) map[int64]int {
	sort.Slice(ids, func(i, j int) bool {
		if demand[ids[i]] != demand[ids[j]] {
			return demand[ids[i]] < demand[ids[j]]
		}
		return ids[i] < ids[j]
	})
	out := map[int64]int{}
	left := total
	for i, id := range ids {
		share := left / (len(ids) - i)
		give := min(demand[id], share)
		out[id] = give
		left -= give
	}
	return out
}

// pushPolicies runs after every poll cycle: lowers first, then raises.
func (m *Manager) pushPolicies(ctx context.Context) {
	tw := time.Now()
	m.policyMu.Lock()
	defer m.policyMu.Unlock()
	waitMs := time.Since(tw).Milliseconds()
	defer func(t time.Time) {
		m.Log.Debug("policy pass", "wait_ms", waitMs, "ms", time.Since(t).Milliseconds())
	}(time.Now())
	ns, err := m.S.ListNodes(ctx)
	if err != nil {
		return
	}
	var nodes []polNode
	byID := map[int64]*store.Node{}
	for _, n := range ns {
		byID[n.ID] = n
		if !n.Enrolled {
			continue
		}
		m.mu.Lock()
		unsupported := m.noPolicy[n.ID]
		m.mu.Unlock()
		nodes = append(nodes, polNode{ID: n.ID, Ratio: n.UsageRatio, Epoch: n.UsageEpoch,
			Online: (n.Status == "online" || n.Status == "error") && !unsupported})
	}
	m.mu.Lock()
	for i := range nodes {
		nodes[i].Asked = m.asked[nodes[i].ID]
		delete(m.asked, nodes[i].ID)
	}
	m.mu.Unlock()
	users, err := m.S.PolicyUsers(ctx)
	if err != nil {
		return
	}
	active := map[int64]map[int64]bool{}
	for _, u := range users {
		if (u.SharedSpeed && u.SpeedLimit > 0) || u.DataLimit > 0 { // byte leases use sessions too (v1.4.0)
			active, _ = activeNodesByUser(ctx, m.S)
			break
		}
	}
	for _, raise := range []bool{false, true} {
		list, err := m.S.PolicyRows(ctx)
		if err != nil {
			return
		}
		rows := map[polKey]*store.PolicyRow{}
		for i := range list {
			rows[polKey{list[i].NodeID, list[i].UserID}] = &list[i]
		}
		plan := computePolicy(nodes, users, rows, active, raise)
		if m.Log.Enabled(ctx, slog.LevelDebug) {
			m.debugAsked(nodes, users, rows, active, plan, raise)
		}
		var wg sync.WaitGroup
		for id, p := range plan {
			n := byID[id]
			if n == nil {
				continue
			}
			wg.Add(1)
			go func(n *store.Node, p *contract.Policy) {
				defer wg.Done()
				m.sendPolicy(ctx, n, p)
			}(n, p)
		}
		wg.Wait()
	}
	m.pushDeviceLeases(ctx, nodes, byID)
}

// deviceLeases computes, per node, the device leases of every user with a
// device limit: the limit and the device identities active on the other
// nodes (the node adds its own and admits a new device only within the limit).
func deviceLeases(nodes []polNode, limits map[int64]int, sessions []store.ActiveSession) map[int64]map[int64]contract.DeviceLease {
	byUserNode := map[int64]map[int64]map[string]bool{}
	for _, s := range sessions {
		if limits[s.UserID] == 0 {
			continue
		}
		if byUserNode[s.UserID] == nil {
			byUserNode[s.UserID] = map[int64]map[string]bool{}
		}
		if byUserNode[s.UserID][s.NodeID] == nil {
			byUserNode[s.UserID][s.NodeID] = map[string]bool{}
		}
		byUserNode[s.UserID][s.NodeID][contract.DeviceIdentity(s.Protocol, s.DeviceKey, s.RemoteIP)] = true
	}
	out := map[int64]map[int64]contract.DeviceLease{}
	for _, n := range nodes {
		leases := map[int64]contract.DeviceLease{}
		for uid, lim := range limits {
			seen := map[string]bool{}
			for nid, ids := range byUserNode[uid] {
				if nid == n.ID {
					continue
				}
				for id := range ids {
					seen[id] = true
				}
			}
			others := make([]string, 0, len(seen))
			for id := range seen {
				others = append(others, id)
			}
			sort.Strings(others)
			leases[uid] = contract.DeviceLease{Limit: lim, Others: others}
		}
		out[n.ID] = leases
	}
	return out
}

// pushDeviceLeases sends changed device leases to the online nodes.
func (m *Manager) pushDeviceLeases(ctx context.Context, nodes []polNode, byID map[int64]*store.Node) {
	limits, err := m.S.DeviceLimits(ctx)
	if err != nil {
		return
	}
	sessions, err := m.S.ActiveSessions(ctx, 0)
	if err != nil {
		return
	}
	plan := deviceLeases(nodes, limits, sessions)
	for _, n := range nodes {
		if !n.Online || byID[n.ID] == nil {
			continue
		}
		p := contract.Policy{Epoch: n.Epoch, Devices: plan[n.ID], DevicesSet: true}
		key, _ := json.Marshal(p.Devices)
		m.mu.Lock()
		same := m.devSent[n.ID] == string(key)
		m.mu.Unlock()
		if same {
			continue
		}
		if err := m.call(ctx, byID[n.ID], http.MethodPost, "/v1/policy", p, nil, 10*time.Second); err == nil {
			m.mu.Lock()
			m.devSent[n.ID] = string(key)
			m.mu.Unlock()
		}
	}
}

// sendPolicy pushes one node's changes and records what it confirmed.
func (m *Manager) sendPolicy(ctx context.Context, n *store.Node, p *contract.Policy) {
	var out struct {
		Epoch   string          `json:"epoch"`
		Counted map[int64]int64 `json:"counted"` // agent counter above the new ceiling
	}
	err := m.call(ctx, n, http.MethodPost, "/v1/policy", p, &out, 10*time.Second)
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 404") || strings.Contains(err.Error(), "HTTP 405") {
			m.mu.Lock()
			m.noPolicy[n.ID] = true // agent older than byte leases; retried after it updates
			m.mu.Unlock()
		}
		m.Log.Warn("policy", "node", n.Name, "err", err)
		return
	}
	bytes := map[int64]int64{}
	if out.Epoch == p.Epoch {
		for uid, v := range p.ByteLimits {
			bytes[uid] = effectiveCeiling(v, out.Counted[uid])
		}
		for _, uid := range p.Remove {
			bytes[uid] = -1
		}
	}
	speed := map[int64]int{}
	for uid, v := range p.SpeedMbps {
		speed[uid] = v
	}
	for _, uid := range p.SpeedRemove {
		speed[uid] = 0
	}
	if err := m.S.ConfirmPolicy(ctx, n.ID, out.Epoch, bytes, speed); err != nil {
		m.Log.Error("confirm policy", "node", n.Name, "err", errors.Join(err))
	}
}

// activeNodesByUser maps user -> nodes with live sessions.
func activeNodesByUser(ctx context.Context, s *store.Store) (map[int64]map[int64]bool, error) {
	ss, err := s.ActiveSessions(ctx, 0)
	if err != nil {
		return nil, err
	}
	out := map[int64]map[int64]bool{}
	for _, a := range ss {
		if out[a.UserID] == nil {
			out[a.UserID] = map[int64]bool{}
		}
		out[a.UserID][a.NodeID] = true
	}
	return out, nil
}

// effectiveCeiling is the lease recorded for a node after a push: the
// ceiling sent, or what the node had already counted when that is more (a
// ceiling lowered from a stale counter). Recording the counted value keeps
// bytes the node spent before the push out of the other nodes' grants —
// otherwise they could be spent a second time elsewhere (real test, rc.12).
func effectiveCeiling(sent, counted int64) int64 {
	return max(sent, counted)
}

// startLeaseWaiters runs one lease long-poll per online node whose agent
// supports it (byte lease v2). A waiter ends on any error; the next cycle
// starts it again.
func (m *Manager) startLeaseWaiters(ctx context.Context, ns []*store.Node) {
	for _, n := range ns {
		if !n.Enrolled || n.Status != "online" || !nodeFeature(n, contract.FeatureLeaseWait) {
			continue
		}
		m.mu.Lock()
		if m.waiters == nil {
			m.waiters = map[int64]bool{}
		}
		running := m.waiters[n.ID]
		m.waiters[n.ID] = true
		m.mu.Unlock()
		if !running {
			go m.leaseWaiter(ctx, n)
		}
	}
}

// leaseWaitTimeout is the long-poll's server-side wait.
const leaseWaitTimeout = 15

// leaseWaiter long-polls GET /v1/wait on one node. A newer want generation
// means a user has spent half of its lease there (or is held): the node is
// collected (fresh counters) and the leases are re-planned at once.
func (m *Manager) leaseWaiter(ctx context.Context, n *store.Node) {
	defer func() { m.mu.Lock(); delete(m.waiters, n.ID); m.mu.Unlock() }()
	var since int64 = -1
	for ctx.Err() == nil {
		var out struct {
			Gen  int64   `json:"gen"`
			Want []int64 `json:"want"`
		}
		path := fmt.Sprintf("/v1/wait?since=%d&timeout=%d", max(since, 0), leaseWaitTimeout)
		if since < 0 {
			path = fmt.Sprintf("/v1/wait?since=%d&timeout=1", int64(1)<<62) // learn the generation
		}
		if err := m.call(ctx, n, http.MethodGet, path, nil, &out, (leaseWaitTimeout+10)*time.Second); err != nil {
			return
		}
		woke := since >= 0 && out.Gen > since
		if out.Gen < since {
			woke = len(out.Want) > 0 // agent restarted: generation from zero
		}
		since = out.Gen
		if !woke {
			continue
		}
		t0 := time.Now()
		m.topUp(ctx, n.ID, out.Want)
		m.Log.Debug("lease top-up", "node", n.Name, "users", out.Want, "ms", time.Since(t0).Milliseconds())
	}
}

// topUp collects one node and re-plans the leases (lease top-up request).
func (m *Manager) topUp(ctx context.Context, nodeID int64, want []int64) {
	m.mu.Lock()
	if len(want) > 0 {
		if m.asked == nil {
			m.asked = map[int64]map[int64]bool{}
		}
		if m.asked[nodeID] == nil {
			m.asked[nodeID] = map[int64]bool{}
		}
		for _, uid := range want {
			m.asked[nodeID][uid] = true
		}
	}
	l := m.syncMu[nodeID]
	m.mu.Unlock()
	t0 := time.Now()
	var lockMs, collectMs int64
	if l != nil {
		l.Lock()
		lockMs = time.Since(t0).Milliseconds()
		if n, err := m.S.GetNode(ctx, nodeID); err == nil {
			m.collectUsage(ctx, n)
		}
		l.Unlock()
		collectMs = time.Since(t0).Milliseconds() - lockMs
	}
	t1 := time.Now()
	m.pushPolicies(ctx)
	// v1.6.0 (V-22): a node also wakes the panel when it admits a new device
	// of a limited user; two nodes that admitted one each at the same moment
	// are both collected now, so the newer device is rejected here instead
	// of at the next 5 s poll
	m.enforceDevices(ctx)
	m.Log.Debug("lease top-up steps", "node", nodeID, "users", want, "lock_ms", lockMs, "collect_ms", collectMs, "policy_ms", time.Since(t1).Milliseconds())
}

// debugAsked logs, for every user a node asked a top-up for, what the pass
// saw on each node and what it planned (VASLID_LOG_LEVEL=debug).
func (m *Manager) debugAsked(nodes []polNode, users []store.QuotaUser, rows map[polKey]*store.PolicyRow, active map[int64]map[int64]bool, plan policyPlan, raise bool) {
	asked := map[int64]bool{}
	for _, n := range nodes {
		for uid := range n.Asked {
			asked[uid] = true
		}
	}
	for _, u := range users {
		if !asked[u.ID] {
			continue
		}
		var b strings.Builder
		for _, n := range nodes {
			r := rows[polKey{n.ID, u.ID}]
			if r == nil {
				fmt.Fprintf(&b, " n%d:-", n.ID)
				continue
			}
			planned := "="
			if p := plan[n.ID]; p != nil {
				if v, ok := p.ByteLimits[u.ID]; ok {
					planned = strconv.FormatInt((v-r.Cum)>>10, 10) + "K"
				}
			}
			ago := int64(-1)
			if r.ActiveAt > 0 {
				ago = policyNow() - r.ActiveAt
			}
			fmt.Fprintf(&b, " n%d:online=%v asked=%v lease=%dK rate=%d held=%v active_ago=%ds sess=%v plan=%s",
				n.ID, n.Online, n.Asked[u.ID], (r.ByteLimit-r.Cum)>>10, r.Rate, r.Held, ago, active[u.ID][n.ID], planned)
		}
		m.Log.Debug("policy for asked user", "user", u.ID, "raise", raise, "remaining_k", (u.DataLimit-u.UsedBytes)>>10, "nodes", b.String())
	}
}
