//go:build linux

package agent

import (
	"context"

	"github.com/google/nftables"
)

// nlKernel reads and moves quota thresholds over netlink (no process per
// read: the lease watch moves thresholds up to every 25 ms near a ceiling).
type nlKernel struct {
	nsFd int // network namespace (0: the agent's own; tests use a scratch one)
}

func (k nlKernel) conn() (*nftables.Conn, error) {
	if k.nsFd > 0 {
		return nftables.New(nftables.WithNetNSFd(k.nsFd))
	}
	return nftables.New()
}

var kqTableRef = &nftables.Table{Name: KQTable, Family: nftables.TableFamilyINet}

func (k nlKernel) Quotas() (map[string][2]uint64, error) {
	c, err := k.conn()
	if err != nil {
		return nil, err
	}
	objs, err := c.GetObjects(kqTableRef)
	if err != nil {
		return nil, err
	}
	out := make(map[string][2]uint64, len(objs))
	for _, o := range objs {
		if q, ok := o.(*nftables.QuotaObj); ok {
			out[q.Name] = [2]uint64{q.Bytes, q.Consumed}
		}
	}
	return out, nil
}

// SetOver: NEWOBJ without NLM_F_EXCL updates an existing quota object's
// threshold and keeps its counter (verified on Ubuntu 24.04, kernel 6.8).
func (k nlKernel) SetOver(over map[string]uint64) error {
	c, err := k.conn()
	if err != nil {
		return err
	}
	for name, v := range over {
		c.AddObj(&nftables.QuotaObj{Table: kqTableRef, Name: name, Bytes: v, Over: true})
	}
	return c.Flush()
}

// newKQKernel returns the netlink backend when nft is usable on this host.
func newKQKernel(r Runner) kqKernel {
	if _, err := r.Run(context.Background(), "nft", "--version"); err != nil {
		return nil
	}
	return nlKernel{}
}
