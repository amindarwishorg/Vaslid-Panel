package api

import (
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

func TestRecommendEngine(t *testing.T) {
	wg := contract.TunnelBenchResult{Engine: contract.TunnelWireGuard, OK: true, UpMbps: 300, DownMbps: 320, RTTms: 103}
	ips := contract.TunnelBenchResult{Engine: contract.TunnelIPsec, OK: true, UpMbps: 450, DownMbps: 460, RTTms: 103}
	direct := contract.TunnelBenchResult{Engine: "direct", OK: true, UpMbps: 900, DownMbps: 900}
	if got := recommendEngine([]contract.TunnelBenchResult{direct, wg, ips}, false); got != contract.TunnelIPsec {
		t.Fatalf("faster engine not chosen: %s", got)
	}
	// IPsec clients on the exit IP: only WireGuard carries them
	if got := recommendEngine([]contract.TunnelBenchResult{direct, wg, ips}, true); got != contract.TunnelWireGuard {
		t.Fatalf("with IPsec clients: %s", got)
	}
	// failed engines are never recommended; direct is not an engine
	wg.OK = false
	if got := recommendEngine([]contract.TunnelBenchResult{direct, wg, ips}, true); got != contract.TunnelIPsec {
		t.Fatalf("only ipsec worked: %s", got)
	}
	ips.OK = false
	if got := recommendEngine([]contract.TunnelBenchResult{direct, wg, ips}, false); got != "" {
		t.Fatalf("nothing worked: %q", got)
	}
	// loss counts: a lossy fast engine loses
	a := contract.TunnelBenchResult{Engine: contract.TunnelWireGuard, OK: true, UpMbps: 200, DownMbps: 200, Loss: 0}
	b := contract.TunnelBenchResult{Engine: contract.TunnelIPsec, OK: true, UpMbps: 220, DownMbps: 220, Loss: 0.4}
	if got := recommendEngine([]contract.TunnelBenchResult{a, b}, false); got != contract.TunnelWireGuard {
		t.Fatalf("lossy engine chosen: %s", got)
	}
}
