package engine

import (
	"os"
	"testing"
)

// VASLID_IKE_PROBE=host: a real IKE_SA_INIT round trip (test servers only).
func TestProbeIKEReal(t *testing.T) {
	h := os.Getenv("VASLID_IKE_PROBE")
	if h == "" {
		t.Skip("VASLID_IKE_PROBE not set")
	}
	t.Log(ProbeIKE(h, 500, 6000, 3))
}

func TestIKESAInitShape(t *testing.T) {
	p, spi := ikeSAInit()
	if len(p) != 376 || p[17] != 0x20 || p[18] != 34 || string(p[:8]) != string(spi) {
		t.Fatalf("IKE_SA_INIT: len %d", len(p))
	}
	if int(p[24])<<24|int(p[25])<<16|int(p[26])<<8|int(p[27]) != len(p) {
		t.Fatal("length field")
	}
}
