package nodes

import (
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

func TestCertCoreStatus(t *testing.T) {
	tls := &store.Core{Protocol: contract.ProtoXray, Inbounds: []*store.Inbound{{Tag: "a7-vless-tcp-tls"}}}
	reality := &store.Core{Protocol: contract.ProtoXray, Inbounds: []*store.Inbound{{Tag: "a7-vless-tcp-reality"}}}
	hy := &store.Core{Protocol: contract.ProtoHysteria2}
	pending := "certificate: a7-vless-tcp-tls: obtaining a Let's Encrypt certificate for x.example.com (in progress; self-signed until then); a7-vless-tcp-tls: obtaining a Let's Encrypt certificate for x.example.com (in progress; self-signed until then)"
	failed := "certificate: a7-vless-tcp-tls: ACME for x.example.com failed (DNS must point to this node and port 80 must be reachable): boom; serving self-signed until retry"
	cases := []struct {
		c        *store.Core
		err      string
		st, want string
	}{
		{tls, pending, "running", "certificate: a7-vless-tcp-tls: obtaining a Let's Encrypt certificate for x.example.com (in progress; self-signed until then)"},
		{reality, pending, "running", ""},
		{tls, failed, "error", failed},
		{reality, failed, "running", ""},
		{hy, "certificate: obtaining a Let's Encrypt certificate for x.example.com (in progress; self-signed until then)", "running", "certificate: obtaining a Let's Encrypt certificate for x.example.com (in progress; self-signed until then)"},
		{hy, "certificate: ACME for x failed", "error", "certificate: ACME for x failed"},
	}
	for i, c := range cases {
		st, msg := certCoreStatus(c.c, c.err)
		if st != c.st || msg != c.want {
			t.Errorf("%d: %s %q, want %s %q", i, st, msg, c.st, c.want)
		}
	}
}
