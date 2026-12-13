package xrayver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestCompareAndRange(t *testing.T) {
	if Compare("v26.11.9", "v26.10.31") != 1 || Compare("v26.1.13", "v26.1.13") != 0 || Compare("v25.9.11", "v26.1.1") != -1 || Compare("x", "v1.0.0") != -1 {
		t.Fatal("compare")
	}
	cases := map[string]bool{"v26.1.13": true, "v26.5.9": true, "v26.7.10": true, "v26.7.11": false, "v25.12.8": false}
	for tag, want := range cases {
		if got := inRange(tag, ">= v26.1.13, < v26.7.11"); got != want {
			t.Errorf("%s: %v", tag, got)
		}
	}
	if inRange("v26.1.13", ">= v26.1.13") != true || inRange("v1.0.0", "") || inRange("v1.0.0", "~> 1.0") {
		t.Error("range forms")
	}
}

// The real lists (Dec 2026) in miniature: GHSA-5wf9-h793-w73c covers
// ">= v26.1.13" with the fix in v26.7.11 (GitHub gives only the lower bound).
func TestFetchClassify(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			w.WriteHeader(403)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases"):
			w.Write([]byte(`[
 {"tag_name":"v26.11.9","name":"Xray-core v26.11.9","prerelease":false,"published_at":"2026-11-09T00:00:00Z","body":"<script>x</script> notes","assets":[{"name":"Xray-linux-64.zip"},{"name":"Xray-linux-64.zip.dgst"},{"name":"Xray-linux-arm64-v8a.zip"},{"name":"Xray-linux-arm64-v8a.zip.dgst"}]},
 {"tag_name":"v26.9.30","prerelease":true,"published_at":"2026-09-30T00:00:00Z","assets":[{"name":"Xray-linux-64.zip"},{"name":"Xray-linux-64.zip.dgst"}]},
 {"tag_name":"v26.3.27","prerelease":false,"published_at":"2026-03-27T00:00:00Z","assets":[{"name":"Xray-linux-64.zip"},{"name":"Xray-linux-64.zip.dgst"}]},
 {"tag_name":"draft1","draft":true},
 {"tag_name":"v25.12.8","prerelease":false,"assets":[{"name":"Xray-linux-64.zip"},{"name":"Xray-linux-64.zip.dgst"}]},
 {"tag_name":"v25.8.3","prerelease":false,"assets":[{"name":"Xray-linux-64.zip"}]}
]`))
		case strings.HasSuffix(r.URL.Path, "/security-advisories"):
			w.Write([]byte(`[{"ghsa_id":"GHSA-5wf9-h793-w73c","severity":"low","summary":"pinnedPeerCertSha256","html_url":"https://github.com/XTLS/Xray-core/security/advisories/GHSA-5wf9-h793-w73c","vulnerabilities":[{"vulnerable_version_range":">= v26.1.13, < v26.7.11","patched_versions":">= v26.7.11"}]}]`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	f := &Fetcher{Base: srv.URL, HTTP: srv.Client(), TTL: 3600e9}
	rs, _, err := f.Releases(context.Background(), 20, false)
	if err != nil || len(rs) != 5 {
		t.Fatalf("%v %+v", err, rs)
	}
	by := map[string]Release{}
	for _, r := range rs {
		by[r.Tag] = r
	}
	if r := by["v26.11.9"]; !r.Recommended || !r.AMD64 || !r.ARM64 || r.Vulnerable() || r.Published == 0 {
		t.Errorf("v26.11.9 %+v", r)
	}
	if r := by["v26.3.27"]; !r.Vulnerable() || r.Advisories[0].ID != "GHSA-5wf9-h793-w73c" || r.ARM64 {
		t.Errorf("v26.3.27 %+v", r)
	}
	if !by["v26.9.30"].Prerelease || by["v25.12.8"].Vulnerable() || !by["v25.8.3"].Incompatible || by["v25.8.3"].AMD64 {
		t.Errorf("%+v", by)
	}
	// auto: newest stable, compatible, not vulnerable, asset present, newer
	if r, ok := AutoTarget(rs, "v25.12.8", "", "amd64"); !ok || r.Tag != "v26.11.9" {
		t.Errorf("auto from v25.12.8: %v %+v", ok, r)
	}
	if _, ok := AutoTarget(rs, "bundled", "v26.11.9", "amd64"); ok {
		t.Error("auto update over the newest")
	}
	if _, ok := AutoTarget(rs[1:], "v25.12.8", "", "amd64"); ok { // v26.9.30 pre, v26.3.27 vulnerable
		t.Error("auto took a pre-release or a vulnerable release")
	}
	// cached
	srv.Close()
	if rs2, _, err := f.Releases(context.Background(), 2, false); err != nil || len(rs2) != 2 {
		t.Errorf("cache: %v %d", err, len(rs2))
	}
}

func TestRecommendedMatchesBuild(t *testing.T) {
	b, err := os.ReadFile("../../scripts/release/build.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`XRAY_RELEASE="\$\{XRAY_RELEASE:-(v[0-9.]+)\}"`).FindSubmatch(b)
	if m == nil || string(m[1]) != Recommended {
		t.Fatalf("build.sh bundles %s, xrayver.Recommended is %s", m, Recommended)
	}
}
