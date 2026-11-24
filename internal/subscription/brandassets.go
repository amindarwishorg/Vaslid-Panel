package subscription

import (
	"crypto/sha256"
	"encoding/hex"
	"html/template"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/amindarwishorg/vaslid-panel/internal/brand"
)

// BrandAssetsDir is the path segment, below the subscription path, under
// which the brand files are served: <sub_path>/_/brand/<version>/<file>.
// "_" can never be a subscription token (tokens are 16-64 letters/digits).
const BrandAssetsDir = "_/brand"

var brandOnce struct {
	sync.Once
	version string
	tokens  string
	fonts   string
	logo    string
	favicon string
}

func loadBrand() {
	brandOnce.Do(func() {
		var names []string
		fs.WalkDir(brand.Static, ".", func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				names = append(names, p)
			}
			return nil
		})
		sort.Strings(names)
		h := sha256.New()
		for _, n := range names {
			b, _ := fs.ReadFile(brand.Static, n)
			h.Write([]byte(n))
			h.Write(b)
		}
		brandOnce.version = hex.EncodeToString(h.Sum(nil))[:12]
		b, _ := fs.ReadFile(brand.Static, "tokens.css")
		brandOnce.tokens = string(b)
		b, _ = fs.ReadFile(brand.Static, "fonts.css")
		brandOnce.fonts = string(b)
		b, _ = fs.ReadFile(brand.Static, "logo/vaslid-logo-mono.svg")
		brandOnce.logo = string(b)
		b, _ = fs.ReadFile(brand.Static, "logo/favicon.svg")
		brandOnce.favicon = string(b)
	})
}

// BrandVersion is a content hash of the embedded brand files; it is part of
// the asset URLs so they can be cached as immutable.
func BrandVersion() string { loadBrand(); return brandOnce.version }

var brandTypes = map[string]string{
	".woff2": "font/woff2",
	".css":   "text/css; charset=utf-8",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".ico":   "image/x-icon",
}

// BrandFile returns an embedded brand file for the asset route. name is the
// part after <version>/ (for example "fonts/Inter-Variable.woff2"). Only
// regular files with a known type are served: no directory listings, and
// "..", absolute, empty or backslash paths are refused.
func BrandFile(name string) (data []byte, contentType string, ok bool) {
	if name == "" || !fs.ValidPath(name) || strings.ContainsAny(name, `\:`) {
		return nil, "", false
	}
	ct, known := brandTypes[path.Ext(name)]
	if !known {
		return nil, "", false
	}
	st, err := fs.Stat(brand.Static, name)
	if err != nil || !st.Mode().IsRegular() {
		return nil, "", false
	}
	b, err := fs.ReadFile(brand.Static, name)
	if err != nil {
		return nil, "", false
	}
	return b, ct, true
}

var safeBaseRe = regexp.MustCompile(`^[A-Za-z0-9/_.\-]*$`)

// brandCSS returns tokens.css and fonts.css for inlining in the page, with
// the font URLs pointing at base (the asset route). base is built from the
// validated sub path; anything unexpected is escaped so it cannot leave the
// CSS string.
func brandCSS(base string) (tokens, fonts template.CSS) {
	loadBrand()
	if !safeBaseRe.MatchString(base) {
		base = (&url.URL{Path: base}).EscapedPath()
		base = strings.NewReplacer(`"`, "%22", `'`, "%27", `(`, "%28", `)`, "%29", `\`, "%5C").Replace(base)
	}
	f := strings.ReplaceAll(brandOnce.fonts, `url("fonts/`, `url("`+base+`/fonts/`)
	// our own embedded files (no user data)
	return template.CSS(brandOnce.tokens), template.CSS(f)
}

// brandLogo is the full logo (mark and wordmark, currentColor) for inline
// use; the page colours the mark with the brand gradient.
func brandLogo() template.HTML { loadBrand(); return template.HTML(brandOnce.logo) }

// brandFavicon is favicon.svg as a data: URL (img-src data: in the CSP).
func brandFavicon() template.URL {
	loadBrand()
	return template.URL("data:image/svg+xml," + url.PathEscape(strings.Join(strings.Fields(brandOnce.favicon), " ")))
}
