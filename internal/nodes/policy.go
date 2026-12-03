package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"sort"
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
	// speedSaturated: a node using this share of its speed allocation wants
	// more. Real test (rc.5): TCP behind a 2 Mbit/s policer over a real path
	// reached only ~65 % of the share, so with 85 % the shares never grew and
	// the user stayed at the floor (1.3 of 40 Mbit/s).
	speedSaturated = 0.6
	// leaseRecent / leaseRecentRate: a node where the user had traffic in
	// the last leaseRecent seconds weighs at least leaseRecentRate.
	leaseRecent     = 15 * 60
	leaseRecentRate = 4 << 20
	// leaseIdleCap: while the user is active on some node, a node where it is
	// idle (no traffic now or recently) holds at most this much of the rest;
	// the active nodes share everything else. Real node (v1.1.0-rc.2, two
	// nodes, user active on one): the idle node's proportional slice (≈ 2.5 %
	// of the rest at 20 Mbit/s) was still unused when the active node's lease
	// ran out, so the user was cut 1.3–1.5 MiB before the end of a 100 MiB
	// quota. The idle node keeps enough to start a session there.
	leaseIdleCap = 1 << 20
)

// policyNow is the clock of the lease computation (tests replace it).
var policyNow = func() int64 { return time.Now().Unix() }

// polNode is a node as the policy computation sees it.
type polNode struct {
	ID     int64
	Ratio  float64
	Epoch  string
	Online bool // reachable now (can receive a new policy)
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
func computePolicy(nodes []polNode, users []store.QuotaUser, rows map[polKey]*store.PolicyRow, active map[int64]map[int64]bool, shared bool, raise bool) policyPlan {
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
				if r.ActiveAt > 0 && policyNow()-r.ActiveAt < leaseRecent {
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
				if r := row(n.ID, u.ID); r.Held && w[n.ID] > 0 && (r.Rate > 0 || (r.ActiveAt > 0 && policyNow()-r.ActiveAt < leaseRecent)) {
					w[n.ID] = math.Max(w[n.ID], math.Max(maxW, 1<<20))
				}
				if n.Online {
					sumW += w[n.ID]
				}
			}
			// idle nodes while the user is active elsewhere: capped slice
			isActive := func(n polNode) bool {
				r := row(n.ID, u.ID)
				return r.Rate > 0 || (r.ActiveAt > 0 && policyNow()-r.ActiveAt < leaseRecent)
			}
			idleCapped := map[int64]bool{}
			var activeW, idleTaken float64
			anyActive := false
			for _, n := range nodes {
				if n.Online && n.Ratio > 0 && isActive(n) {
					anyActive = true
				}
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
					idleTaken += math.Min(remaining*w[n.ID]/sumW, leaseIdleCap)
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
						target = math.Min(target, leaseIdleCap)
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
					if r.Held || left < leaseRefresh*float64(desired-r.Cum) {
						plan.node(n).ByteLimits[u.ID] = desired
					}
				}
			}
		}
		// ---- shared speed ----
		if shared && u.SpeedLimit > 0 {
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
			if r.Speed > 0 && (!shared || !speedLimited(users, k.user)) {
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

func speedLimited(users []store.QuotaUser, uid int64) bool {
	for _, u := range users {
		if u.ID == uid {
			return u.SpeedLimit > 0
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
	users, err := m.S.PolicyUsers(ctx)
	if err != nil {
		return
	}
	shared := m.S.Setting(ctx, store.SetSpeedScope) == "total"
	active := map[int64]map[int64]bool{}
	if shared {
		active, _ = activeNodesByUser(ctx, m.S)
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
		plan := computePolicy(nodes, users, rows, active, shared, raise)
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
