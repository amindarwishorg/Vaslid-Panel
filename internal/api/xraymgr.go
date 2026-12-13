package api

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/xrayver"
)

// Xray version manager (v1.6.0, V-15/V-16). The panel lists official
// releases, tells a node which one to run and turns automatic updates on or
// off per node (off by default). The node's agent does the work and keeps
// the result; panel and node updates never change the version an admin chose.

var (
	xrayReleases = xrayver.NewFetcher()
	// XrayAutoInterval: how often automatic updates are checked.
	XrayAutoInterval = 6 * time.Hour
	xrayAutoMu       sync.Mutex // one automatic round at a time
)

func (s *Server) xrayReleaseList(ctx context.Context, refresh bool) ([]xrayver.Release, time.Time, error) {
	return xrayReleases.Releases(ctx, 20, refresh)
}

// listXrayReleases: GET /api/xray/releases[?refresh=1]
func (s *Server) listXrayReleases(w http.ResponseWriter, r *http.Request) {
	rs, at, err := s.xrayReleaseList(r.Context(), r.URL.Query().Get("refresh") == "1")
	out := map[string]any{"releases": rs, "recommended": xrayver.Recommended, "min_compatible": xrayver.MinCompatible}
	if !at.IsZero() {
		out["fetched_at"] = at.Unix()
	}
	if err != nil {
		out["error"] = "فهرست نسخه‌های Xray از GitHub دریافت نشد: " + err.Error()
	}
	if rs == nil {
		out["releases"] = []xrayver.Release{}
	}
	writeJSON(w, 200, out)
}

func (s *Server) xrayNode(w http.ResponseWriter, r *http.Request) (*store.Node, bool) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return nil, false
	}
	n, err := s.S.GetNode(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return nil, false
	}
	if !protocols.NodeHasFeature(n, contract.FeatureXrayManager) {
		badRequest(w, "ایجنت این نود مدیریت نسخه Xray را پشتیبانی نمی‌کند؛ ابتدا نود را آپدیت کنید")
		return nil, false
	}
	return n, true
}

// nodeXray: GET /api/nodes/{id}/xray
func (s *Server) nodeXray(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	n, err := s.S.GetNode(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	set, _ := s.S.GetNodeXray(r.Context(), n.ID)
	out := map[string]any{"supported": protocols.NodeHasFeature(n, contract.FeatureXrayManager), "setting": set, "xray_version": n.XrayVersion}
	if out["supported"] == true {
		st, err := s.Nodes.XrayInfo(r.Context(), n)
		if err != nil {
			out["error"] = "نود در دسترس نیست: " + err.Error()
		} else {
			out["state"] = st
		}
	}
	writeJSON(w, 200, out)
}

// checkXrayTarget refuses what a node must not be told to run: unknown
// tags, releases without an asset for the node, incompatible releases.
func (s *Server) checkXrayTarget(ctx context.Context, version, arch string) (*xrayver.Release, error) {
	if version == "bundled" {
		return nil, nil
	}
	rs, _, err := s.xrayReleaseList(ctx, false)
	if err != nil && rs == nil {
		return nil, fmt.Errorf("فهرست نسخه‌ها در دسترس نیست: %v", err)
	}
	for i := range rs {
		r := rs[i]
		if r.Tag != version {
			continue
		}
		if r.Incompatible {
			return nil, fmt.Errorf("Xray %s قدیمی‌تر از %s است و با پیکربندی نودها سازگار نیست", version, xrayver.MinCompatible)
		}
		if arch == "arm64" && !r.ARM64 || arch != "arm64" && !r.AMD64 {
			return nil, fmt.Errorf("Xray %s فایل رسمی برای معماری %s ندارد", version, arch)
		}
		return &r, nil
	}
	return nil, fmt.Errorf("Xray %s در فهرست ۲۰ نسخه اخیر رسمی نیست", version)
}

// installNodeXray: POST /api/nodes/{id}/xray/install {version}
func (s *Server) installNodeXray(w http.ResponseWriter, r *http.Request) {
	n, ok := s.xrayNode(w, r)
	if !ok {
		return
	}
	var in struct {
		Version string `json:"version"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	cur, err := s.Nodes.XrayInfo(r.Context(), n)
	if err != nil {
		writeJSON(w, 502, map[string]string{"error": "نود در دسترس نیست: " + err.Error()})
		return
	}
	if _, err := s.checkXrayTarget(r.Context(), in.Version, cur.Arch); err != nil {
		badRequest(w, err.Error())
		return
	}
	actor := principal(r).Username
	st, err := s.Nodes.XrayInstall(r.Context(), n, in.Version, actor)
	s.audit(r, "xray_install", n.Name, fmt.Sprintf("%s -> %s: %s", cur.Current, in.Version, errOrOK(err)))
	if err != nil {
		writeJSON(w, 422, map[string]any{"error": "نصب Xray انجام نشد: " + err.Error(), "state": st})
		return
	}
	s.Nodes.SyncNow(r.Context(), n.ID)
	writeJSON(w, 200, map[string]any{"state": st})
}

// rollbackNodeXray: POST /api/nodes/{id}/xray/rollback
func (s *Server) rollbackNodeXray(w http.ResponseWriter, r *http.Request) {
	n, ok := s.xrayNode(w, r)
	if !ok {
		return
	}
	st, err := s.Nodes.XrayRollback(r.Context(), n, principal(r).Username)
	s.audit(r, "xray_rollback", n.Name, errOrOK(err))
	if err != nil {
		writeJSON(w, 422, map[string]any{"error": "بازگشت نسخه Xray انجام نشد: " + err.Error(), "state": st})
		return
	}
	s.Nodes.SyncNow(r.Context(), n.ID)
	writeJSON(w, 200, map[string]any{"state": st})
}

// autoNodeXray: PUT /api/nodes/{id}/xray/auto {enabled}
func (s *Server) autoNodeXray(w http.ResponseWriter, r *http.Request) {
	n, ok := s.xrayNode(w, r)
	if !ok {
		return
	}
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.SetNodeXrayAuto(r.Context(), n.ID, in.Enabled); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "xray_auto", n.Name, fmt.Sprint(in.Enabled))
	set, _ := s.S.GetNodeXray(r.Context(), n.ID)
	writeJSON(w, 200, set)
}

// runXrayAuto: POST /api/xray/auto/run — one automatic round now.
func (s *Server) runXrayAuto(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"results": s.XrayAutoRound(r.Context(), principal(r).Username)})
}

func errOrOK(err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	return "ok"
}

// XrayAutoLoop runs XrayAutoRound every XrayAutoInterval.
func (s *Server) XrayAutoLoop(ctx context.Context) {
	t := time.NewTicker(XrayAutoInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.XrayAutoRound(ctx, "auto")
		}
	}
}

// XrayAutoRound updates, one node at a time (staged rollout, id order),
// every node with automatic updates on to the newest stable, compatible
// release without a known advisory. A failure (the agent rolls back by
// itself) stops the round: the remaining nodes keep their version until the
// next round. Results are kept per node and in the audit log.
func (s *Server) XrayAutoRound(ctx context.Context, by string) []map[string]string {
	if !xrayAutoMu.TryLock() {
		return []map[string]string{{"result": "another round is running"}}
	}
	defer xrayAutoMu.Unlock()
	ids, err := s.S.AutoXrayNodes(ctx)
	if err != nil || len(ids) == 0 {
		return []map[string]string{}
	}
	rs, _, err := s.xrayReleaseList(ctx, true)
	if err != nil && rs == nil {
		s.S.Audit(ctx, by, "xray_auto_update", "", "release list: "+err.Error(), "")
		return []map[string]string{{"result": "release list unavailable: " + err.Error()}}
	}
	var out []map[string]string
	stop := false
	for _, id := range ids {
		n, err := s.S.GetNode(ctx, id)
		if err != nil {
			continue
		}
		res := map[string]string{"node": n.Name}
		record := func(r string) {
			res["result"] = r
			s.S.SetNodeXrayAutoResult(ctx, id, r)
			out = append(out, res)
		}
		if stop {
			record("skipped: an earlier node of this round failed")
			continue
		}
		if !protocols.NodeHasFeature(n, contract.FeatureXrayManager) || n.Status == "offline" {
			record("skipped: node offline or agent without the Xray manager")
			continue
		}
		cur, err := s.Nodes.XrayInfo(ctx, n)
		if err != nil {
			record("skipped: " + err.Error())
			continue
		}
		target, ok := xrayver.AutoTarget(rs, cur.Current, cur.Bundled, cur.Arch)
		if !ok {
			record("up to date (" + firstNonEmptyStr(cur.Running, cur.Current) + ")")
			continue
		}
		st, err := s.Nodes.XrayInstall(ctx, n, target.Tag, by)
		if err != nil {
			stop = true
			msg := "failed " + target.Tag + ": " + err.Error()
			if st != nil {
				msg += " (node runs " + st.Current + ")"
			}
			record(msg)
			s.S.Audit(ctx, by, "xray_auto_update", n.Name, msg, "")
			continue
		}
		record("updated " + cur.Current + " -> " + target.Tag)
		s.S.Audit(ctx, by, "xray_auto_update", n.Name, cur.Current+" -> "+target.Tag, "")
		s.Nodes.SyncNow(ctx, n.ID)
	}
	return out
}
