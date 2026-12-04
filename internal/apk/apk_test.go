package apk

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// fixture.apk: built with aapt2 from a minimal manifest and signed (v2+v3)
// by apksigner with a throwaway test key (testdata only; never a real key).
const fixtureSigner = "394a02aef0f3c15fa878912f109e7f4998f5bf4aa24a04de20819f2e1bd9ae40"

func TestInspectFixture(t *testing.T) {
	info, err := Inspect("testdata/fixture.apk")
	if err != nil {
		t.Fatal(err)
	}
	if info.Package != "com.vaslid.fixture" || info.VersionCode != 1002003 || info.VersionName != "1.2.3-test" || info.MinSDK != 26 {
		t.Fatalf("manifest: %+v", info)
	}
	if info.SignerSHA256 != fixtureSigner || info.Scheme != "v3" {
		t.Fatalf("signer: %s (%s), apksigner says %s", info.SignerSHA256, info.Scheme, fixtureSigner)
	}
}

// The stamp lands in the signing block, a second stamp replaces the first,
// and the signer, version and ZIP contents are unchanged.
func TestStampKeepsTheAPKValid(t *testing.T) {
	orig, _ := os.ReadFile("testdata/fixture.apk")
	s1, err := Stamp(orig, []byte(`{"v":1,"panel":"https://a.example"}`))
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := ReadStamp(s1); string(p) != `{"v":1,"panel":"https://a.example"}` {
		t.Fatalf("stamp: %q", p)
	}
	s2, err := Stamp(s1, []byte(`{"v":1,"panel":"https://b.example"}`))
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := ReadStamp(s2); string(p) != `{"v":1,"panel":"https://b.example"}` {
		t.Fatalf("restamp: %q", p)
	}
	info, err := InspectBytes(s2)
	if err != nil || info.SignerSHA256 != fixtureSigner || info.VersionCode != 1002003 {
		t.Fatalf("stamped apk: %+v %v", info, err)
	}
	if p, _ := ReadStamp(orig); p != nil {
		t.Fatal("original must have no stamp")
	}
	if bytes.Equal(s1, orig) {
		t.Fatal("stamp changed nothing")
	}
	// the real verifier, when the Android SDK is installed (CI runners have it)
	sdk := os.Getenv("ANDROID_HOME")
	if sdk == "" {
		if h, _ := os.UserHomeDir(); runtime.GOOS == "darwin" {
			sdk = filepath.Join(h, "Library/Android/sdk")
		}
	}
	signers, _ := filepath.Glob(filepath.Join(sdk, "build-tools", "*", "apksigner"))
	if len(signers) == 0 || exec.Command("java", "-version").Run() != nil {
		t.Skip("apksigner or a Java runtime not installed: structural checks only")
	}
	f := filepath.Join(t.TempDir(), "stamped.apk")
	os.WriteFile(f, s2, 0o644)
	out, err := exec.Command(signers[len(signers)-1], "verify", "--min-sdk-version", "26", f).CombinedOutput()
	if err != nil {
		t.Fatalf("apksigner rejects the stamped APK: %v\n%s", err, out)
	}
}

func TestInspectRejectsGarbage(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("PK\x05\x06"), bytes.Repeat([]byte{0}, 100)} {
		if _, err := InspectBytes(b); err == nil {
			t.Fatalf("garbage accepted: %q", b)
		}
	}
}

func FuzzInspect(f *testing.F) {
	orig, _ := os.ReadFile("testdata/fixture.apk")
	f.Add(orig)
	f.Fuzz(func(t *testing.T, b []byte) {
		InspectBytes(b) // must not panic
		ReadStamp(b)
		Stamp(b, []byte("x"))
	})
}
