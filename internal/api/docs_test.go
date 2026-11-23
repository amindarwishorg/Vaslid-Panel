package api

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every route registered by the panel must appear in docs/api.md, so the API
// reference stays complete for people building another front end or scripts.
func TestAPIDocsListEveryRoute(t *testing.T) {
	doc, err := os.ReadFile("../../docs/api.md")
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob("*.go")
	re := regexp.MustCompile(`HandleFunc\("(GET|POST|PUT|DELETE) (/api/[^"]+)"`)
	seen := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			seen++
			method, path := m[1], m[2]
			ok := false
			for _, line := range strings.Split(string(doc), "\n") {
				cells := strings.Split(line, "|")
				if len(cells) > 3 && strings.TrimSpace(cells[2]) == path && strings.Contains(cells[1], method) {
					ok = true
					break
				}
			}
			if !ok {
				t.Errorf("docs/api.md does not document %s %s", method, path)
			}
		}
	}
	if seen < 70 {
		t.Fatalf("only %d routes found; the route pattern changed", seen)
	}
}
