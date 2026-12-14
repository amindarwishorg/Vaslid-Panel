package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/certs"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/version"
)

// Handler returns the agent's HTTP API (mounted behind mTLS).
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	read := func(r *http.Request, v any) error {
		return json.NewDecoder(io.LimitReader(r.Body, 64<<20)).Decode(v)
	}
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { write(w, 200, a.Status()) })
	// IP pool discovery: local IPv4 addresses (+ EC2 associations)
	mux.HandleFunc("GET /v1/ips", func(w http.ResponseWriter, r *http.Request) { write(w, 200, a.DiscoverIPs(r.Context())) })
	// v1.6.0: Xray version manager
	mux.HandleFunc("GET /v1/xray", func(w http.ResponseWriter, r *http.Request) { write(w, 200, a.XrayManagerInfo(r.Context())) })
	mux.HandleFunc("POST /v1/xray/install", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Version string `json:"version"`
			By      string `json:"by"`
		}
		if err := read(r, &in); err != nil {
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		st, err := a.InstallXray(r.Context(), in.Version, in.By)
		if err != nil {
			write(w, 422, map[string]any{"error": err.Error(), "state": st})
			return
		}
		write(w, 200, st)
	})
	mux.HandleFunc("POST /v1/xray/rollback", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			By string `json:"by"`
		}
		read(r, &in)
		st, err := a.RollbackXray(r.Context(), in.By)
		if err != nil {
			write(w, 422, map[string]any{"error": err.Error(), "state": st})
			return
		}
		write(w, 200, st)
	})
	// v1.6.0: configure an address assigned at the provider on the OS
	mux.HandleFunc("POST /v1/ips/configure", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			LocalIP string `json:"local_ip"`
		}
		if err := read(r, &in); err != nil {
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		oa, err := a.ConfigureIP(r.Context(), in.LocalIP)
		if err != nil {
			write(w, 422, map[string]string{"error": err.Error()})
			return
		}
		go func() {
			if err := a.reapply(context.Background()); err != nil {
				a.Log.Warn("re-apply after configuring an address", "err", err)
			}
		}()
		write(w, 200, oa)
	})
	// digest of the last applied state (post-restore review of the panel);
	// no secret leaves the node: only sha256 digests per user
	mux.HandleFunc("GET /v1/applied", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		st := a.state
		rev := a.applied
		a.mu.Unlock()
		at := a.panelApplyTime()
		d := contract.AppliedDigest{Revision: rev, Users: contract.UserDigests(st), PoolOwners: contract.PoolOwners(st), PoolAccess: contract.PoolAccess(st),
			Devices: contract.DeviceIDs(st), IPsec: contract.IPsecDigests(st)}
		if !at.IsZero() {
			d.AppliedAt = at.Unix()
		}
		write(w, 200, d)
	})
	mux.HandleFunc("PUT /v1/state", func(w http.ResponseWriter, r *http.Request) {
		var st contract.NodeState
		if err := read(r, &st); err != nil {
			write(w, 400, map[string]string{"error": "invalid state: " + err.Error()})
			return
		}
		if a.Cfg.NodeID != 0 && st.NodeID != a.Cfg.NodeID {
			write(w, 409, map[string]string{"error": "state is for another node"})
			return
		}
		// Detached from the request: a panel that stops waiting must not
		// abort an apply halfway (config written, service not restarted —
		// the next apply would then see nothing to do). Real 2-node test.
		ctx, cancel := detached(r)
		defer cancel()
		err := a.Apply(ctx, &st)
		a.markPanelApply()
		resp := map[string]any{"applied_revision": st.Revision}
		if err != nil {
			resp["error"] = err.Error()
		}
		write(w, 200, resp)
	})
	mux.HandleFunc("POST /v1/usage", func(w http.ResponseWriter, r *http.Request) {
		var req contract.UsageRequest
		if err := read(r, &req); err != nil {
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		resp, err := a.Usage(req.AckSeq, req.AckEpoch)
		if err != nil {
			write(w, 500, map[string]string{"error": err.Error()})
			return
		}
		write(w, 200, resp)
	})
	mux.HandleFunc("POST /v1/kick", func(w http.ResponseWriter, r *http.Request) {
		var req contract.KickRequest
		if err := read(r, &req); err != nil {
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		ctx, cancel := detached(r)
		defer cancel()
		if err := a.Kick(ctx, req); err != nil {
			write(w, 500, map[string]string{"error": err.Error()})
			return
		}
		write(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /v1/policy", func(w http.ResponseWriter, r *http.Request) {
		var p contract.Policy
		if err := read(r, &p); err != nil {
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		ctx, cancel := detached(r)
		defer cancel()
		counted, err := a.SetPolicyCounted(ctx, p)
		if err != nil {
			write(w, 500, map[string]string{"error": err.Error()})
			return
		}
		epoch, _, _ := a.journal.CumSnapshot()
		resp := map[string]any{"ok": true, "epoch": epoch}
		if len(counted) > 0 {
			resp["counted"] = counted // panels without lease accounting ignore it
		}
		write(w, 200, resp)
	})
	// lease top-up long-poll (leasewant.go): returns when a user asks for
	// more of its quota (generation above since) or after timeout seconds
	mux.HandleFunc("GET /v1/wait", func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		sec, _ := strconv.Atoi(r.URL.Query().Get("timeout"))
		if sec <= 0 || sec > 55 {
			sec = 25
		}
		write(w, 200, a.WaitLease(r.Context(), since, time.Duration(sec)*time.Second))
	})
	mux.HandleFunc("POST /v1/update", func(w http.ResponseWriter, r *http.Request) {
		var req UpdateRequest
		if err := read(r, &req); err != nil {
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		if err := a.StartUpdate(r.Context(), req); err != nil {
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		write(w, 200, map[string]bool{"started": true})
	})
	mux.HandleFunc("GET /v1/update", func(w http.ResponseWriter, r *http.Request) {
		state, log := a.UpdateLog(r.Context())
		write(w, 200, map[string]string{"state": state, "log": log})
	})
	mux.HandleFunc("POST /v1/cert/csr", func(w http.ResponseWriter, r *http.Request) {
		csr, err := a.rotationCSR()
		if err != nil {
			write(w, 500, map[string]string{"error": err.Error()})
			return
		}
		write(w, 200, map[string]string{"csr": csr})
	})
	mux.HandleFunc("POST /v1/cert/install", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			CertPEM string `json:"cert_pem"`
		}
		if err := read(r, &req); err != nil {
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		if err := a.installRotatedCert(req.CertPEM); err != nil {
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		write(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /v1/tunnel/bench", func(w http.ResponseWriter, r *http.Request) {
		var req contract.TunnelBenchRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			write(w, 400, map[string]string{"error": "bad request"})
			return
		}
		out, err := a.TunnelBench(r.Context(), req)
		if err != nil {
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		write(w, 200, out)
	})
	mux.HandleFunc("GET /v1/ping", func(w http.ResponseWriter, r *http.Request) {
		t := r.URL.Query().Get("target")
		if _, _, err := net.SplitHostPort(t); err != nil {
			write(w, 400, map[string]string{"error": "target must be host:port"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		write(w, 200, Ping(ctx, t))
	})
	return mux
}

// Serve runs the mTLS API until ctx ends.
func (a *Agent) Serve(ctx context.Context) error {
	crt, key, _, ca := a.certPaths()
	err := a.certSrc.Load(crt, key)
	var tc *tls.Config
	if err == nil {
		tc, err = certs.AgentServerTLS(&a.certSrc, ca)
	}
	if err != nil {
		return fmt.Errorf("agent is not enrolled (%w); run the node install command from the panel", err)
	}
	srv := &http.Server{Addr: fmt.Sprintf(":%d", a.Cfg.ListenPort), Handler: a.guardHandler(a.fenceHandler(a.Handler())), TLSConfig: tc,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 120 * time.Second, IdleTimeout: 120 * time.Second,
		ErrorLog: log.New(quietProbes{os.Stderr}, "", log.LstdFlags)}
	go func() {
		<-ctx.Done()
		sctx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		srv.Shutdown(sctx)
	}()
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	err = srv.Serve(tls.NewListener(ln, tc))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// EnrollOptions configures first-time enrolment.
type EnrollOptions struct {
	PanelURL string
	Token    string
	Port     int
	// PanelSHA256 optionally pins the panel's TLS leaf certificate (hex).
	PanelSHA256 string
}

// Enroll registers this node with the panel using a one-time token and
// stores the issued certificate, the CA and the agent config.
func Enroll(ctx context.Context, cfg Config, o EnrollOptions) error {
	if !strings.HasPrefix(o.PanelURL, "https://") {
		return errors.New("panel URL must start with https://")
	}
	if err := os.MkdirAll(cfg.EtcDir, 0o700); err != nil {
		return err
	}
	keyPEM, csrPEM, err := certs.NewCSR()
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	body, _ := json.Marshal(contract.EnrollRequest{Token: o.Token, CSRPEM: csrPEM, Hostname: host, Port: o.Port, AgentVersion: version.Version})
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if o.PanelSHA256 != "" {
		want := strings.ToLower(strings.ReplaceAll(o.PanelSHA256, ":", ""))
		tc.InsecureSkipVerify = true // replaced by the explicit pin check below
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no panel certificate")
			}
			s := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if hex.EncodeToString(s[:]) != want {
				return errors.New("panel certificate does not match the pinned fingerprint")
			}
			return nil
		}
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(o.PanelURL, "/")+"/api/agent/enroll", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach the panel at %s: %w", o.PanelURL, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		return fmt.Errorf("panel rejected enrolment (HTTP %d): %s", resp.StatusCode, e.Error)
	}
	var er contract.EnrollResponse
	if err := json.Unmarshal(raw, &er); err != nil {
		return fmt.Errorf("invalid enrolment response: %w", err)
	}
	if _, err := writeFileAtomic(filepath.Join(cfg.EtcDir, "agent.key"), []byte(keyPEM), 0o600); err != nil {
		return err
	}
	if _, err := writeFileAtomic(filepath.Join(cfg.EtcDir, "agent.crt"), []byte(er.CertPEM), 0o644); err != nil {
		return err
	}
	if _, err := writeFileAtomic(filepath.Join(cfg.EtcDir, "ca.crt"), []byte(er.CACertPEM), 0o644); err != nil {
		return err
	}
	cfg.PanelURL, cfg.NodeID, cfg.ListenPort = o.PanelURL, er.NodeID, o.Port
	b, _ := json.MarshalIndent(cfg, "", "  ")
	if _, err := writeFileAtomic(filepath.Join(cfg.EtcDir, "agent.json"), b, 0o600); err != nil {
		return err
	}
	if er.PanelIP != "" {
		os.WriteFile(filepath.Join(cfg.EtcDir, "panel-ip"), []byte(er.PanelIP+"\n"), 0o644)
	}
	return nil
}

// quietProbes drops "TLS handshake error ...: EOF" lines: the panel measures
// host latency of UDP-only protocols by opening and closing a TCP connection
// to the agent port, which logged one such line per probe (5/min per node).
type quietProbes struct{ w io.Writer }

func (q quietProbes) Write(p []byte) (int, error) {
	if l := strings.TrimSpace(string(p)); strings.Contains(l, "TLS handshake error") && strings.HasSuffix(l, ": EOF") {
		return len(p), nil
	}
	return q.w.Write(p)
}

// detached returns a context that outlives the panel's request (bounded).
func detached(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Minute)
}
