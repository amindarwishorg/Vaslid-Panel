package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/jobs"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// benchmarkTunnel measures every engine between a relay and the node of an
// exit IP (and the direct path) in a background job, stores the results
// and recommends an engine. Measured on the real path, never assumed.
func (s *Server) benchmarkTunnel(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RelayNodeID int64 `json:"relay_node_id"`
		ExitIPID    int64 `json:"exit_ip_id"`
		Seconds     int   `json:"seconds"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	ctx := r.Context()
	relay, err := s.S.GetNode(ctx, in.RelayNodeID)
	if err != nil || relay.Role != "relay" {
		writeErr(w, store.ErrTunnelRelay)
		return
	}
	ip, err := s.S.GetNodeIP(ctx, in.ExitIPID)
	if err != nil {
		writeErr(w, store.ErrTunnelExitIP)
		return
	}
	exit, err := s.S.GetNode(ctx, ip.NodeID)
	if err != nil {
		writeErr(w, err)
		return
	}
	if !protocols.NodeHasFeature(relay, contract.FeatureTunnel) || !protocols.NodeHasFeature(exit, contract.FeatureTunnel) {
		badRequest(w, "ایجنت سرور ورودی یا نود خروجی تانل را پشتیبانی نمی‌کند؛ ابتدا آپدیت کنید")
		return
	}
	if in.Seconds < 2 || in.Seconds > 10 {
		in.Seconds = 5
	}
	exitAddr := ""
	cores, _ := s.S.ListCores(ctx, "")
	if ipv, err := protocols.LoadIPView(ctx, s.S, cores); err == nil {
		if m := ipv.MainIP(exit.ID); m != nil && net.ParseIP(m.PublicIP) != nil {
			exitAddr = m.PublicIP
		}
	}
	if exitAddr == "" && net.ParseIP(exit.Address) != nil {
		exitAddr = exit.Address
	}
	if exitAddr == "" {
		if ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", exit.Address); err == nil && len(ips) > 0 {
			exitAddr = ips[0].String()
		}
	}
	relayAddr := relay.PublicIP
	if net.ParseIP(relay.Address) != nil {
		relayAddr = relay.Address
	}
	// IKEv2/XAuth/L2TP on this IP are carried only by the WireGuard engine
	ipsecClients := len(protocols.TunnelNotCarried(&store.Tunnel{ExitNodeID: exit.ID, ExitIPID: ip.ID, Engine: contract.TunnelIPsec}, cores, mustIPView(ctx, s, cores), hostsOf(ctx, s))) > 0
	s.audit(r, "tunnel_benchmark", relay.Name+" → "+ip.PublicIP, "")
	job := s.Jobs.Start("tunnel-benchmark", relay.Name+" → "+ip.PublicIP, principal(r).AdminID, func(ctx context.Context, j *jobs.Job) error {
		var results []contract.TunnelBenchResult
		j.Logf(fmt.Sprintf("مسیر مستقیم %s → %s ...", relay.Name, exitAddr))
		results = append(results, s.benchEngine(ctx, j, relay, exit, "direct", 0, exitAddr, relayAddr, in.Seconds))
		for i, eng := range []string{contract.TunnelWireGuard, contract.TunnelIPsec} {
			j.Logf("تانل " + eng + " ...")
			results = append(results, s.benchEngine(ctx, j, relay, exit, eng, 16001+i, exitAddr, relayAddr, in.Seconds))
		}
		rec := recommendEngine(results, ipsecClients)
		if _, err := s.S.SaveTunnelBenchmark(context.Background(), relay.ID, ip.ID, results, rec); err != nil {
			return err
		}
		j.Logf("پیشنهاد: " + rec)
		if ipsecClients && rec == contract.TunnelWireGuard {
			for _, r := range results {
				if r.Engine == contract.TunnelIPsec && r.OK {
					j.Logf("دلیل: این IP هسته IKEv2/XAuth/L2TP دارد و فقط موتور WireGuard آن‌ها را از تانل عبور می‌دهد (با موتور IPsec این پروتکل‌ها مستقیم می‌مانند). مدیر می‌تواند موتور را دستی تغییر دهد.")
				}
			}
		}
		return nil
	})
	writeJSON(w, 200, map[string]string{"job_id": job.ID})
}

func (s *Server) benchEngine(ctx context.Context, j *jobs.Job, relay, exit *store.Node, engine string, slot int, exitAddr, relayAddr string, secs int) contract.TunnelBenchResult {
	res := contract.TunnelBenchResult{Engine: engine}
	if engine == "direct" {
		listen := contract.TunnelSpec{Engine: "direct", Slot: 16099}
		if err := s.Nodes.TunnelBench(ctx, exit, contract.TunnelBenchRequest{Action: "listen", Spec: listen, Seconds: secs}, nil); err != nil {
			res.Error = "exit: " + err.Error()
			j.Logf(benchLine(res))
			return res
		}
		err := s.benchRunOn(ctx, relay, contract.TunnelBenchRequest{Action: "run", Spec: contract.TunnelSpec{Engine: "direct"}, Seconds: secs, DirectAddr: exitAddr}, &res)
		var stop map[string]float64
		s.Nodes.TunnelBench(context.Background(), exit, contract.TunnelBenchRequest{Action: "stop", Seconds: secs}, &stop)
		res.CPUExit = stop["cpu"]
		if err != nil {
			res.Error = err.Error()
		}
		j.Logf(benchLine(res))
		return res
	}
	keys := store.NewTunnelKeysForBench()
	rs, es := benchSpec(engine, slot, "relay", exitAddr), benchSpec(engine, slot, "exit", relayAddr)
	rs.PrivateKey, rs.PeerPublicKey, es.PrivateKey, es.PeerPublicKey = keys.RelayPriv, keys.ExitPub(), keys.ExitPriv, keys.RelayPub()
	if engine == contract.TunnelIPsec {
		rs.PrivateKey, rs.PeerPublicKey, es.PrivateKey, es.PeerPublicKey = "", "", "", ""
		rs.PSK, es.PSK = keys.IPsecPSK, keys.IPsecPSK
	} else {
		rs.PSK, es.PSK = keys.WGPSK, keys.WGPSK
	}
	if err := s.Nodes.TunnelBench(ctx, exit, contract.TunnelBenchRequest{Action: "listen", Spec: es, Seconds: secs}, nil); err != nil {
		res.Error = "exit: " + err.Error()
		j.Logf(benchLine(res))
		return res
	}
	err := s.benchRunOn(ctx, relay, contract.TunnelBenchRequest{Action: "run", Spec: rs, Seconds: secs}, &res)
	var stop map[string]float64
	s.Nodes.TunnelBench(context.Background(), exit, contract.TunnelBenchRequest{Action: "stop", Seconds: secs}, &stop)
	res.CPUExit = stop["cpu"]
	res.Engine = engine
	if err != nil {
		res.OK, res.Error = false, err.Error()
	}
	j.Logf(benchLine(res))
	return res
}

// benchRunOn starts a run on the relay's agent and waits for its result
// (polled: a run takes longer than one agent request may).
func (s *Server) benchRunOn(ctx context.Context, relay *store.Node, req contract.TunnelBenchRequest, res *contract.TunnelBenchResult) error {
	if err := s.Nodes.TunnelBench(ctx, relay, req, nil); err != nil {
		return err
	}
	deadline := time.Now().Add(time.Duration(req.Seconds*3+150) * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
		var out struct {
			Done   bool                        `json:"done"`
			Result *contract.TunnelBenchResult `json:"result"`
		}
		if err := s.Nodes.TunnelBench(ctx, relay, contract.TunnelBenchRequest{Action: "result", Seconds: req.Seconds}, &out); err != nil {
			continue // one lost poll is not a failed run
		}
		if out.Done && out.Result != nil {
			*res = *out.Result
			return nil
		}
	}
	return fmt.Errorf("benchmark did not finish in time")
}

func benchSpec(engine string, slot int, role, peer string) contract.TunnelSpec {
	b := slot * 4
	relayIn, exitIn := fmt.Sprintf("100.100.%d.%d", b/256, b%256+1), fmt.Sprintf("100.100.%d.%d", b/256, b%256+2)
	t := contract.TunnelSpec{Slot: slot, Version: 1, Role: role, Engine: engine, PeerAddr: peer, Port: store.TunnelPortBase + slot, MTU: 1420,
		InnerLocal: relayIn, InnerPeer: exitIn, ExitLocal: exitIn, LocalID: "relay-" + strconv.Itoa(slot) + ".bench.vaslid", PeerID: "exit-" + strconv.Itoa(slot) + ".bench.vaslid"}
	if engine == contract.TunnelIPsec {
		t.MTU = 1400
	}
	if role == "exit" {
		t.InnerLocal, t.InnerPeer = exitIn, relayIn
		t.LocalID, t.PeerID = t.PeerID, t.LocalID
	}
	return t
}

func benchLine(r contract.TunnelBenchResult) string {
	if !r.OK {
		return fmt.Sprintf("  %s: ناموفق — %s", r.Engine, r.Error)
	}
	return fmt.Sprintf("  %s: RTT %.1f ms، jitter %.1f ms، loss %.0f٪، آپلود %.0f، دانلود %.0f، دوطرفه %.0f Mbit/s، MTU %d، CPU ورودی %.0f٪ / خروجی %.0f٪، handshake %d ms",
		r.Engine, r.RTTms, r.JitterMs, r.Loss*100, r.UpMbps, r.DownMbps, r.BidiMbps, r.MTU, r.CPURelay, r.CPUExit, r.HandshakeMs)
}

// recommendEngine picks the tunnel engine with the best measured balance:
// the lower of upload and download (what a user notices first), less for
// loss, then latency and CPU as tie-breakers. Only engines that worked.
// When the exit IP serves IKEv2/XAuth/L2TP clients, WireGuard wins if it
// worked at all: the IPsec engine cannot carry them.
func recommendEngine(rs []contract.TunnelBenchResult, ipsecClients bool) string {
	if ipsecClients {
		for _, r := range rs {
			if r.Engine == contract.TunnelWireGuard && r.OK {
				return contract.TunnelWireGuard
			}
		}
	}
	best, score := "", -1.0
	for _, r := range rs {
		if r.Engine == "direct" || !r.OK {
			continue
		}
		v := min(r.UpMbps, r.DownMbps)*0.6 + (r.UpMbps+r.DownMbps)/2*0.4
		v *= 1 - r.Loss
		v -= r.RTTms * 0.05
		v -= (r.CPURelay + r.CPUExit) * 0.02
		if v > score {
			best, score = r.Engine, v
		}
	}
	return best
}

func (s *Server) lastBenchmark(w http.ResponseWriter, r *http.Request) {
	relay, _ := strconv.ParseInt(r.URL.Query().Get("relay_node_id"), 10, 64)
	ip, _ := strconv.ParseInt(r.URL.Query().Get("exit_ip_id"), 10, 64)
	b, err := s.S.LatestTunnelBenchmark(r.Context(), relay, ip)
	if err != nil {
		writeJSON(w, 200, map[string]any{"benchmark": nil})
		return
	}
	writeJSON(w, 200, map[string]any{"benchmark": b})
}

func mustIPView(ctx context.Context, s *Server, cores []*store.Core) *protocols.IPView {
	v, _ := protocols.LoadIPView(ctx, s.S, cores)
	return v
}

func hostsOf(ctx context.Context, s *Server) []*store.Host {
	h, _ := s.S.ListHosts(ctx, "")
	return h
}
