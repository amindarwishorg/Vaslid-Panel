package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// v1.8.0: a module the kernel already has counts as present without modprobe.
func TestModuleLoaded(t *testing.T) {
	d := t.TempDir()
	old := sysModuleDir
	sysModuleDir = d
	defer func() { sysModuleDir = old }()
	if moduleLoaded("l2tp_ppp") {
		t.Fatal("absent module reported loaded")
	}
	if err := os.Mkdir(filepath.Join(d, "l2tp_ppp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !moduleLoaded("l2tp_ppp") {
		t.Fatal("loaded module not seen")
	}
}
