package nodes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Post-restore review (v1.0.2).
//
// A backup is a picture of the past: users disabled, deleted or whose links
// were reset after it come back with a restore, and so do dedicated IPs
// that changed owner since. The nodes still hold the state they applied
// last (the newer one). Before a restored panel pushes anything to a node it
// compares that node's digests (contract.AppliedDigest: per-user credential
// digests and pool owners, no secrets) with its own state:
//   - a user whose credentials differ (reset after the backup) is disabled:
//     the backup's credentials are the revoked ones;
//   - a user the restored panel serves but no reviewed node serves any more
//     (revoked or deleted after the backup) is disabled;
//   - a dedicated IP whose owner differs is disabled (old owner held off).
// Every action is in the activity log; the admin re-enables consciously.
// Users absent from the backup (created after it) are not restored at all.

// RestoreReviewWindow bounds the review: nodes not reached within it are
// skipped (the review then finishes with the nodes reached).
const RestoreReviewWindow = 2 * time.Hour

type reviewState struct {
	Started  int64          `json:"started"`
	BackupAt int64          `json:"backup_at"` // creation time of the restored backup
	Done     []int64        `json:"done"`      // nodes reviewed
	Present  map[int64]bool `json:"present"`   // served by a reviewed node
	Missing  map[int64]bool `json:"missing"`   // expected by this panel, absent on a reviewed node
	// DeviceCreds (v1.8.0): the backup's devices had their own credentials
	// on the nodes (set at the restore); devices are compared only then.
	DeviceCreds bool `json:"device_creds"`
	// DevGone/DevKept (v1.8.0): devices a node with a state newer than the
	// backup no longer serves / still serves. Revocation waits for the end
	// of the review and needs no newer node to still serve the device, so
	// one wrong (or compromised) node cannot revoke a device on its own word
	// while another node vouches for it.
	DevGone map[int64]string `json:"dev_gone,omitempty"`
	DevKept map[int64]bool   `json:"dev_kept,omitempty"`
}

func (m *Manager) loadReview(ctx context.Context) (*reviewState, bool) {
	v := m.S.Setting(ctx, store.SetRestoreReview)
	if v == "" {
		return nil, false
	}
	var r reviewState
	if json.Unmarshal([]byte(v), &r) != nil || r.Started == 0 {
		// marker of a fresh restore ({"backup_at":...}): start now
		r.Started = time.Now().Unix()
	}
	if r.Present == nil {
		r.Present = map[int64]bool{}
	}
	if r.Missing == nil {
		r.Missing = map[int64]bool{}
	}
	return &r, true
}

func (m *Manager) saveReview(ctx context.Context, r *reviewState) {
	b, _ := json.Marshal(r)
	m.S.SetSetting(ctx, store.SetRestoreReview, string(b))
}

// restoreReview runs once per node after a restore, before the first push.
func (m *Manager) restoreReview(ctx context.Context, n *store.Node) {
	m.reviewMu.Lock()
	defer m.reviewMu.Unlock()
	r, pending := m.loadReview(ctx)
	if !pending {
		return
	}
	for _, id := range r.Done {
		if id == n.ID {
			m.finishReview(ctx, r, false)
			return
		}
	}
	var d contract.AppliedDigest
	if err := m.call(ctx, n, http.MethodGet, "/v1/applied", nil, &d, 15*time.Second); err != nil {
		m.Log.Warn("post-restore review: node digest unavailable", "node", n.Name, "err", err)
		if strings.Contains(err.Error(), "HTTP 404") { // agent older than v1.0.2: nothing to compare
			r.Done = append(r.Done, n.ID)
			m.saveReview(ctx, r)
		}
		return
	}
	r.Done = append(r.Done, n.ID)
	// only a state the node applied after the backup tells what changed
	// since (a node offline before the backup holds an older one; agents
	// restarted since report no time and are compared too: their state is
	// the newest they have)
	newer := d.AppliedAt == 0 || r.BackupAt == 0 || d.AppliedAt >= r.BackupAt
	if d.Revision > 0 && newer { // the node has applied a state: compare
		env := protocols.Env{}
		if m.Env != nil {
			env = m.Env()
		}
		sn, err := protocols.LoadSnapshot(ctx, m.S, env)
		if err != nil {
			return
		}
		mine := sn.BuildNodeState(n.ID, 1)
		want := contract.UserDigests(mine)
		var reset []int64
		for uid, dg := range want {
			got, ok := d.Users[uid]
			switch {
			case !ok:
				r.Missing[uid] = true
			case got != dg:
				reset = append(reset, uid)
				r.Present[uid] = true
			default:
				r.Present[uid] = true
			}
		}
		// v1.8.0 agents: IPsec credentials (left out of Users)
		if d.IPsec != nil {
			for uid, dg := range contract.IPsecDigests(mine) {
				got, ok := d.IPsec[uid]
				switch {
				case !ok:
					r.Missing[uid] = true
				case got != dg:
					if !containsID(reset, uid) {
						reset = append(reset, uid)
					}
					r.Present[uid] = true
				default:
					r.Present[uid] = true
				}
			}
		}
		if len(reset) > 0 {
			m.holdUsers(ctx, reset, "credentials changed after the backup on node "+n.Name+" (link reset): the restored ones are revoked")
		}
		m.reviewDevices(ctx, r, n, d, mine)
		owners := contract.PoolOwners(mine)
		access := contract.PoolAccess(mine)
		ips, _ := m.S.ListNodeIPs(ctx, n.ID)
		for _, ip := range ips {
			if ip.Status == store.IPDisabled {
				continue
			}
			want, inMine := owners[ip.LocalIP]
			got, onNode := d.PoolOwners[ip.LocalIP]
			why := ""
			if inMine && onNode && want != got && want != 0 {
				why = fmt.Sprintf("owner %d in the backup, %d on node %s", want, got, n.Name)
			}
			// v1.1.0 agents also report shared addresses: the users of a
			// selected IP (or public) changed after the backup
			if wa, ok := access[ip.LocalIP]; ok && d.PoolAccess != nil && onNode {
				if ga := d.PoolAccess[ip.LocalIP]; ga != wa {
					why = fmt.Sprintf("access %q in the backup, %q on node %s", wa, ga, n.Name)
				}
			}
			if why == "" {
				continue
			}
			if _, err := m.S.SetNodeIPDisabled(ctx, ip.ID, true, "restore-review"); err == nil {
				m.S.Audit(ctx, "system", "restore_review_ip", ip.PublicIP, why+": IP disabled until the admin decides", "")
			}
		}
	}
	m.saveReview(ctx, r)
	m.finishReview(ctx, r, false)
}

// reviewDevices (v1.8.0): a device of the backup that a node state newer
// than the backup does not serve, while that state serves its user, was
// revoked after the backup (by the admin, by a login-code change, or its
// link was revoked). It is revoked again here, so its link and its
// credentials never work again, also when the restore had no live
// database to read revocations from (V-23). Compared only with agents
// that report devices, with a state applied after the backup at a known
// time, and when the backup's devices had their own credentials.
func (m *Manager) reviewDevices(ctx context.Context, r *reviewState, n *store.Node, d contract.AppliedDigest, mine *contract.NodeState) {
	if d.Devices == nil || !r.DeviceCreds || r.BackupAt == 0 || d.AppliedAt < r.BackupAt {
		return
	}
	served := map[int64]bool{}
	for _, ds := range d.Devices {
		for _, id := range ds {
			served[id] = true
		}
	}
	var gone []int64
	for uid, ds := range contract.DeviceIDs(mine) {
		if _, ok := d.Users[uid]; !ok {
			if _, ok := d.IPsec[uid]; !ok {
				continue // the node does not serve the user: says nothing about its devices
			}
		}
		for _, id := range ds {
			if !served[id] {
				gone = append(gone, id)
			}
		}
	}
	if r.DevGone == nil {
		r.DevGone = map[int64]string{}
	}
	if r.DevKept == nil {
		r.DevKept = map[int64]bool{}
	}
	for id := range served {
		r.DevKept[id] = true
	}
	for _, id := range gone {
		if _, ok := r.DevGone[id]; !ok {
			r.DevGone[id] = n.Name
		}
	}
}

// revokeGoneDevices revokes, at the end of the review, the backup's devices
// that a node with a newer state dropped and no such node still serves.
func (m *Manager) revokeGoneDevices(ctx context.Context, r *reviewState) int {
	var ids []int64
	for id := range r.DevGone {
		if !r.DevKept[id] {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	n := 0
	for _, id := range ids {
		if err := m.S.RevokeAppDevice(ctx, id, "restore review: revoked after the backup"); err != nil {
			m.Log.Error("post-restore review: revoke device", "device", id, "err", err)
			continue
		}
		n++
		m.S.Audit(ctx, "system", "restore_review_device", strconv.FormatInt(id, 10), "revoked: node "+r.DevGone[id]+" (state newer than the backup) no longer served this device and no other node did", "")
	}
	for id := range r.DevGone {
		if r.DevKept[id] {
			m.S.Audit(ctx, "system", "restore_review_device_conflict", strconv.FormatInt(id, 10), "kept: node "+r.DevGone[id]+" no longer served this device but another node with a newer state did", "")
		}
	}
	return n
}

func containsID(ids []int64, id int64) bool {
	for _, v := range ids {
		if v == id {
			return true
		}
	}
	return false
}

// finishReview ends the review when every enrolled node was reviewed or the
// window passed: users served by no reviewed node are disabled.
func (m *Manager) finishReview(ctx context.Context, r *reviewState, force bool) {
	ns, _ := m.S.ListNodes(ctx)
	done := map[int64]bool{}
	for _, id := range r.Done {
		done[id] = true
	}
	all := true
	for _, n := range ns {
		if n.Enrolled && !done[n.ID] {
			all = false
		}
	}
	if !all && !force && time.Since(time.Unix(r.Started, 0)) < RestoreReviewWindow {
		return
	}
	var gone []int64
	for uid := range r.Missing {
		if !r.Present[uid] {
			gone = append(gone, uid)
		}
	}
	sort.Slice(gone, func(i, j int) bool { return gone[i] < gone[j] })
	if len(gone) > 0 && len(r.Done) > 0 {
		m.holdUsers(ctx, gone, "served by no node any more (disabled or deleted after the backup)")
	}
	revoked := m.revokeGoneDevices(ctx, r)
	m.S.SetSetting(ctx, store.SetRestoreReview, "")
	m.S.Audit(ctx, "system", "restore_review_done", "", fmt.Sprintf("%d nodes compared, %d users held for review, %d devices revoked", len(r.Done), len(gone), revoked), "")
}

func (m *Manager) holdUsers(ctx context.Context, uids []int64, why string) {
	if len(uids) == 0 {
		return
	}
	if _, err := m.S.SetForcedStatus(ctx, uids, store.StatusDisabled); err != nil {
		m.Log.Error("post-restore review", "err", err)
		return
	}
	ids := make([]string, len(uids))
	for i, u := range uids {
		ids[i] = strconv.FormatInt(u, 10)
	}
	m.S.Audit(ctx, "system", "restore_review_users", strings.Join(ids, ","), "disabled: "+why, "")
	m.S.BumpRevisions(ctx, nil)
}
