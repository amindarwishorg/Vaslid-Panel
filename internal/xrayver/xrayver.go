// Package xrayver lists official Xray-core releases for the panel's Xray
// version manager (v1.6.0): the latest releases from GitHub with their
// security advisories, marked stable / pre-release / recommended (the build
// this Vaslid release bundles and was tested with) / vulnerable (a published
// GitHub advisory covers it) / incompatible (older than the oldest version
// the node config is known to work with). Read-only, no credentials.
package xrayver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Recommended is the Xray release bundled with this Vaslid release
// (scripts/release/build.sh XRAY_RELEASE; a test keeps them equal).
const Recommended = "v26.11.9"

// MinCompatible is the oldest release the rendered node config was tested
// with on a real node (older ones may reject fields the panel renders;
// the agent's `xray run -test` refuses them anyway).
const MinCompatible = "v25.9.11"

// Release is one official Xray-core release.
type Release struct {
	Tag          string     `json:"tag"`
	Name         string     `json:"name"`
	Published    int64      `json:"published"`
	Prerelease   bool       `json:"prerelease"`
	Notes        string     `json:"notes"` // plain text (Markdown source), shown escaped
	URL          string     `json:"url"`
	AMD64        bool       `json:"amd64"`
	ARM64        bool       `json:"arm64"`
	Recommended  bool       `json:"recommended"`
	Incompatible bool       `json:"incompatible"`
	Advisories   []Advisory `json:"advisories,omitempty"`
}

// Vulnerable reports a published advisory for the release.
func (r Release) Vulnerable() bool { return len(r.Advisories) > 0 }

// Advisory is a GitHub security advisory of Xray-core.
type Advisory struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
	Range    string `json:"range"`
	Patched  string `json:"patched"`
	URL      string `json:"url"`
}

var tagRe = regexp.MustCompile(`^v([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$`)

// Parse returns the numeric parts of a release tag.
func Parse(tag string) ([3]int, bool) {
	m := tagRe.FindStringSubmatch(strings.TrimSpace(tag))
	if m == nil {
		return [3]int{}, false
	}
	var v [3]int
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return v, true
}

// Compare compares two tags (-1, 0, 1); invalid tags sort first.
func Compare(a, b string) int {
	va, oka := Parse(a)
	vb, okb := Parse(b)
	switch {
	case !oka && !okb:
		return 0
	case !oka:
		return -1
	case !okb:
		return 1
	}
	for i := range va {
		if va[i] != vb[i] {
			if va[i] < vb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// inRange evaluates a GitHub vulnerable_version_range such as
// ">= v26.1.13, < v26.7.11" (unknown operators: not matched).
func inRange(tag, rng string) bool {
	rng = strings.TrimSpace(rng)
	if rng == "" {
		return false
	}
	for _, part := range strings.Split(rng, ",") {
		f := strings.Fields(strings.TrimSpace(part))
		if len(f) == 1 { // "= v1.2.3" written as "v1.2.3"
			f = []string{"=", f[0]}
		}
		if len(f) != 2 {
			return false
		}
		ref := f[1]
		if !strings.HasPrefix(ref, "v") {
			ref = "v" + ref
		}
		if _, ok := Parse(ref); !ok {
			return false
		}
		c := Compare(tag, ref)
		ok := false
		switch f[0] {
		case ">=":
			ok = c >= 0
		case ">":
			ok = c > 0
		case "<=":
			ok = c <= 0
		case "<":
			ok = c < 0
		case "=", "==":
			ok = c == 0
		}
		if !ok {
			return false
		}
	}
	return true
}

// Fetcher reads and caches the release list.
type Fetcher struct {
	Base   string // https://api.github.com (tests: httptest)
	HTTP   *http.Client
	TTL    time.Duration
	mu     sync.Mutex
	at     time.Time
	cached []Release
	err    error
}

// NewFetcher returns a fetcher for the public GitHub API.
func NewFetcher() *Fetcher {
	return &Fetcher{Base: "https://api.github.com", HTTP: &http.Client{Timeout: 20 * time.Second}, TTL: time.Hour}
}

// Releases returns the latest n releases (cached for TTL; refresh forces).
func (f *Fetcher) Releases(ctx context.Context, n int, refresh bool) ([]Release, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !refresh && f.cached != nil && time.Since(f.at) < f.TTL {
		return cut(f.cached, n), f.at, nil
	}
	rs, err := f.fetch(ctx)
	if err != nil {
		if f.cached != nil { // keep serving the last good list
			return cut(f.cached, n), f.at, err
		}
		return nil, time.Time{}, err
	}
	f.cached, f.at = rs, time.Now()
	return cut(rs, n), f.at, nil
}

func cut(rs []Release, n int) []Release {
	if n > 0 && len(rs) > n {
		rs = rs[:n]
	}
	return append([]Release(nil), rs...)
}

func (f *Fetcher) get(ctx context.Context, path string, v any) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.Base+path, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "vaslid-panel")
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("GitHub %s: HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(v)
}

func (f *Fetcher) fetch(ctx context.Context) ([]Release, error) {
	var raw []struct {
		Tag        string `json:"tag_name"`
		Name       string `json:"name"`
		Body       string `json:"body"`
		Prerelease bool   `json:"prerelease"`
		Draft      bool   `json:"draft"`
		Published  string `json:"published_at"`
		URL        string `json:"html_url"`
		Assets     []struct {
			Name string `json:"name"`
		} `json:"assets"`
	}
	if err := f.get(ctx, "/repos/XTLS/Xray-core/releases?per_page=40", &raw); err != nil {
		return nil, err
	}
	var adv []struct {
		ID       string `json:"ghsa_id"`
		Severity string `json:"severity"`
		Summary  string `json:"summary"`
		URL      string `json:"html_url"`
		Vulns    []struct {
			Range   string `json:"vulnerable_version_range"`
			Patched string `json:"patched_versions"`
		} `json:"vulnerabilities"`
	}
	advErr := f.get(ctx, "/repos/XTLS/Xray-core/security-advisories?per_page=100&state=published", &adv)
	var out []Release
	for _, r := range raw {
		if r.Draft {
			continue
		}
		if _, ok := Parse(r.Tag); !ok {
			continue
		}
		rel := Release{Tag: r.Tag, Name: r.Name, Prerelease: r.Prerelease, URL: githubURL(r.URL), Notes: r.Body}
		if len(rel.Notes) > 20000 {
			rel.Notes = rel.Notes[:20000] + "\n…"
		}
		if t, err := time.Parse(time.RFC3339, r.Published); err == nil {
			rel.Published = t.Unix()
		}
		have := map[string]bool{}
		for _, a := range r.Assets {
			have[a.Name] = true
		}
		rel.AMD64 = have["Xray-linux-64.zip"] && have["Xray-linux-64.zip.dgst"]
		rel.ARM64 = have["Xray-linux-arm64-v8a.zip"] && have["Xray-linux-arm64-v8a.zip.dgst"]
		rel.Recommended = r.Tag == Recommended
		rel.Incompatible = Compare(r.Tag, MinCompatible) < 0
		if advErr == nil {
			for _, a := range adv {
				for _, v := range a.Vulns {
					// GitHub may give only a lower bound (">= v26.1.13") with
					// the fix in patched_versions (real: GHSA-5wf9-h793-w73c)
					if inRange(r.Tag, v.Range) && !inRange(r.Tag, v.Patched) {
						rel.Advisories = append(rel.Advisories, Advisory{ID: a.ID, Severity: a.Severity, Summary: a.Summary, Range: v.Range, Patched: v.Patched, URL: githubURL(a.URL)})
						break
					}
				}
			}
		}
		out = append(out, rel)
	}
	sort.SliceStable(out, func(i, j int) bool { return Compare(out[i].Tag, out[j].Tag) > 0 })
	if advErr != nil {
		return out, nil // releases without advisory marks; logged by the caller via Advisories nil
	}
	return out, nil
}

// AutoTarget is the release an automatic update installs: the newest
// stable, compatible release without a known advisory that has an asset for
// arch, if it is newer than current ("bundled" counts as bundled).
func AutoTarget(rs []Release, current, bundled, arch string) (Release, bool) {
	cur := current
	if cur == "" || cur == "bundled" {
		cur = bundled
	}
	for _, r := range rs { // newest first
		if r.Prerelease || r.Incompatible || r.Vulnerable() {
			continue
		}
		if arch == "arm64" && !r.ARM64 || arch != "arm64" && !r.AMD64 {
			continue
		}
		if Compare(r.Tag, cur) > 0 {
			return r, true
		}
		return Release{}, false // the newest eligible release is not newer
	}
	return Release{}, false
}

// githubURL keeps only links to the Xray-core repository (shown as links).
func githubURL(u string) string {
	if strings.HasPrefix(u, "https://github.com/XTLS/Xray-core/") && !strings.ContainsAny(u, "\"'<> ") {
		return u
	}
	return ""
}
