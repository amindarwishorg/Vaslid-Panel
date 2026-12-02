package api

import (
	"compress/gzip"
	"net/http"
	"strconv"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/subscription"
)

// serveBrandAsset serves an embedded brand file (fonts, icons) for the
// subscription page: <sub_path>/_/brand/<version>/<file>. The version is a
// content hash, so a matching URL is cached as immutable; any other version
// is served but not cached long. No user data, no token: safe to cache.
func serveBrandAsset(w http.ResponseWriter, r *http.Request, rest string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ver, name, ok := strings.Cut(rest, "/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	data, ct, ok := subscription.BrandFile(name)
	if !ok {
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	if ver == subscription.BrandVersion() {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "public, max-age=300")
	}
	if strings.HasSuffix(name, ".svg") {
		// an SVG opened directly must not run script
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	}
	h.Set("Content-Length", strconv.Itoa(len(data)))
	if r.Method == http.MethodHead {
		return
	}
	w.Write(data)
}

// pageLang picks the subscription page's initial language from
// Accept-Language: English when the client prefers English over Persian,
// Persian otherwise (the panel's default). The page can switch either way.
func pageLang(accept string) string {
	bestFa, bestEn := -1.0, -1.0
	for _, part := range strings.Split(accept, ",") {
		tag, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				q = f
			}
		}
		tag = strings.ToLower(strings.TrimSpace(tag))
		switch {
		case tag == "fa" || strings.HasPrefix(tag, "fa-"):
			bestFa = max(bestFa, q)
		case tag == "en" || strings.HasPrefix(tag, "en-"):
			bestEn = max(bestEn, q)
		}
	}
	if bestEn > 0 && bestEn > bestFa {
		return "en"
	}
	return "fa"
}

// subPageCSP is the page's Content-Security-Policy: inline script and style
// only with the per-response nonce, fonts and icons only from this origin
// (the brand asset route) or data: URLs (QR codes, favicon); no network
// access from script, no framing.
func subPageCSP(nonce string) string {
	return "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'nonce-" + nonce + "' 'unsafe-inline'; " +
		"img-src 'self' data:; font-src 'self'; connect-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
}

// writeMaybeGzip writes a page, gzip-compressed when the client accepts it
// (the page is ~40 KB of HTML/CSS; matters on slow mobile networks).
func writeMaybeGzip(w http.ResponseWriter, r *http.Request, page []byte) {
	w.Header().Set("Cache-Control", "no-store")
	if len(page) < 1024 || !acceptsGzip(r.Header.Get("Accept-Encoding")) {
		w.Write(page)
		return
	}
	w.Header().Set("Content-Encoding", "gzip")
	gz, _ := gzip.NewWriterLevel(w, gzip.BestCompression)
	gz.Write(page)
	gz.Close()
}

func acceptsGzip(ae string) bool {
	for _, part := range strings.Split(ae, ",") {
		enc, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if strings.EqualFold(strings.TrimSpace(enc), "gzip") {
			return !strings.Contains(strings.ReplaceAll(params, " ", ""), "q=0") || strings.Contains(params, "q=0.")
		}
	}
	return false
}
