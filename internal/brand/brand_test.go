package brand

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBrandFilesEmbedded(t *testing.T) {
	for _, f := range []string{"fonts/Vazirmatn-Variable.woff2", "fonts/Inter-Variable.woff2", "fonts.css", "tokens.css", "logo/favicon.svg", "logo/favicon.ico", "logo/apple-touch-icon.png", "logo/vaslid-logo.svg", "logo/vaslid-mark-mono.svg"} {
		b, err := fs.ReadFile(Static, f)
		if err != nil || len(b) == 0 {
			t.Fatalf("%s missing: %v", f, err)
		}
	}
	css, _ := fs.ReadFile(Static, "fonts.css")
	if strings.Contains(string(css), "http") {
		t.Fatal("fonts.css must not reference external resources")
	}
	if !strings.Contains(string(MarkSVG()), "currentColor") {
		t.Fatal("mono mark must use currentColor")
	}
}

// web/public carries copies of the favicon files (Vite serves public/ at the
// root); they must stay identical to the brand files.
func TestWebPublicIconsMatchBrand(t *testing.T) {
	for _, f := range []string{"favicon.svg", "favicon.ico", "apple-touch-icon.png"} {
		want, _ := fs.ReadFile(Static, "logo/"+f)
		got, err := os.ReadFile(filepath.Join("..", "..", "web", "public", f))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("web/public/%s differs from internal/brand/files/logo/%s (copy it)", f, f)
		}
	}
}
