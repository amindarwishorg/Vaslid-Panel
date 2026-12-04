package engine

import (
	"context"
	"reflect"
	"unsafe"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/proxy"
)

// closeTunStack works around Xray-core 26.3.27: its TUN inbound
// (proxy/tun.Handler) has no Close, so closing the instance leaves the gVisor
// stack running and its reader goroutine keeps reading the TUN descriptor.
// The app keeps the TUN open across engine restarts (no leak during
// reconnects), so every restart added a reader that stole packets from the
// live engine: connections timed out more often after each reconnect (seen
// on the emulator after network changes).
//
// The stack's Close detaches the link endpoint (stops and waits for the
// readers). The field is unexported: reflection, guarded by
// TestTunHandlerStackField so an Xray upgrade that changes it fails CI.
func closeTunStack(in *core.Instance) {
	im, ok := in.GetFeature(inbound.ManagerType()).(inbound.Manager)
	if !ok {
		return
	}
	h, err := im.GetHandler(context.Background(), "tun")
	if err != nil {
		return
	}
	g, ok := h.(interface{ GetInbound() proxy.Inbound })
	if !ok {
		return
	}
	v := reflect.ValueOf(g.GetInbound())
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return
	}
	f := v.Elem().FieldByName("stack")
	if !f.IsValid() || f.Kind() != reflect.Interface || f.IsNil() {
		return // not the TUN handler (tests use a SOCKS inbound tagged "tun")
	}
	s := reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Interface()
	if c, ok := s.(interface{ Close() error }); ok {
		c.Close()
		logf(1, "tun stack closed")
	}
}
