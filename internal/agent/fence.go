package agent

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Panel instance fencing (v1.0.2).
//
// A panel restored from a backup (migration to another server, recovery)
// has the same CA and node credentials as the panel the backup came from.
// Without fencing both could drive the same nodes at once: the stale one
// would push its older state (users revoked since then come back, released
// dedicated IPs return to their old owners) and collect usage the new one
// never charges. Every request of a v1.0.2+ panel carries its instance
// "<generation>.<id>"; a restore raises the generation. The agent remembers
// the newest instance it has seen and refuses any other instance of the
// same or an older generation (HTTP 409), so after a migration the old panel
// is locked out of every node the new one reached, and two panels restored
// from one backup cannot share a node (the first one to reach it keeps it;
// the other can take over explicitly, which raises its generation).
// Requests without the header (panels older than v1.0.2, e.g. after a panel
// rollback) are accepted as before.

// PanelInstanceHeader carries the panel instance on every agent request.
const PanelInstanceHeader = "X-Vaslid-Panel-Instance"

var panelInstanceRe = regexp.MustCompile(`^([1-9][0-9]{0,9})\.([A-Za-z0-9]{8,64})$`)

// ParsePanelInstance splits "<generation>.<id>".
func ParsePanelInstance(v string) (gen int64, id string, ok bool) {
	m := panelInstanceRe.FindStringSubmatch(v)
	if m == nil {
		return 0, "", false
	}
	g, err := strconv.ParseInt(m[1], 10, 64)
	return g, m[2], err == nil
}

type panelFence struct {
	Gen int64  `json:"gen"`
	ID  string `json:"id"`
}

func (a *Agent) fencePath() string { return filepath.Join(a.Cfg.DataDir, "panel-instance.json") }

// fenceGen is the newest generation the agent has accepted (0 = none).
func (a *Agent) fenceGen() int64 {
	a.fenceMu.Lock()
	defer a.fenceMu.Unlock()
	var cur panelFence
	if b, err := os.ReadFile(a.fencePath()); err == nil {
		json.Unmarshal(b, &cur)
	}
	return cur.Gen
}

// fenceCheck decides whether a request of panel instance v may proceed.
func (a *Agent) fenceCheck(v string) (bool, string) {
	if v == "" {
		return true, "" // panel older than v1.0.2
	}
	gen, id, ok := ParsePanelInstance(v)
	if !ok {
		return false, "invalid panel instance"
	}
	a.fenceMu.Lock()
	defer a.fenceMu.Unlock()
	var cur panelFence
	if b, err := os.ReadFile(a.fencePath()); err == nil {
		json.Unmarshal(b, &cur)
	}
	switch {
	case cur.ID == "" || gen > cur.Gen:
		b, _ := json.Marshal(panelFence{Gen: gen, ID: id})
		if _, err := writeFileAtomic(a.fencePath(), b, 0o600); err != nil {
			return false, "cannot record the panel instance: " + err.Error()
		}
		if cur.ID != "" {
			a.Log.Warn("panel instance changed: the previous panel is locked out", "old_gen", cur.Gen, "new_gen", gen)
		}
		return true, ""
	case gen == cur.Gen && id == cur.ID:
		return true, ""
	default:
		return false, "superseded: this node is managed by another panel instance (generation " + strconv.FormatInt(cur.Gen, 10) + "); this panel was restored from an older backup or is a stale copy"
	}
}

// fenceHandler applies fenceCheck to every mTLS API request.
func (a *Agent) fenceHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ok, why := a.fenceCheck(strings.TrimSpace(r.Header.Get(PanelInstanceHeader))); !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]any{"error": why, "code": "panel_superseded", "generation": a.fenceGen()})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// markPanelApply records when the panel last pushed a state (not the
// re-apply of the stored state at a restart): a restored panel compares
// only node states newer than its backup (nodes/restorereview.go).
func (a *Agent) markPanelApply() {
	writeFileAtomic(filepath.Join(a.Cfg.DataDir, "panel-apply-at"), []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0o600)
}

func (a *Agent) panelApplyTime() time.Time {
	b, err := os.ReadFile(filepath.Join(a.Cfg.DataDir, "panel-apply-at"))
	if err != nil {
		return time.Time{}
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || v <= 0 {
		return time.Time{}
	}
	return time.Unix(v, 0)
}
