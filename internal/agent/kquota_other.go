//go:build !linux

package agent

// newKQKernel: the kernel quota needs Linux nftables.
func newKQKernel(Runner) kqKernel { return nil }
