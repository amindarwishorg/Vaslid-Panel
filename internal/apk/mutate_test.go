package apk

import (
	"math/rand"
	"os"
	"testing"
)

// Security: the panel parses uploaded APKs. Random corruption of a real APK
// must never panic (found by fuzzing: a huge signing-block size wrapped an
// int64 offset and sliced out of range).
func TestMutatedAPKsNeverPanic(t *testing.T) {
	orig, _ := os.ReadFile("testdata/fixture.apk")
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 20000; i++ {
		b := append([]byte(nil), orig...)
		for j := 0; j < 1+r.Intn(8); j++ {
			b[r.Intn(len(b))] = byte(r.Intn(256))
		}
		InspectBytes(b)
		ReadStamp(b)
		Stamp(b, []byte("x"))
	}
}
