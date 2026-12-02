package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/subscription"
)

func TestPageLang(t *testing.T) {
	for in, want := range map[string]string{
		"": "fa", "fa-IR,fa;q=0.9,en;q=0.8": "fa", "en-US,en;q=0.9": "en",
		"en;q=0.5,fa;q=0.9": "fa", "de-DE,en;q=0.3": "en", "de-DE": "fa",
	} {
		if got := pageLang(in); got != want {
			t.Errorf("pageLang(%q)=%q want %q", in, got, want)
		}
	}
}

func TestServeBrandAsset(t *testing.T) {
	v := subscription.BrandVersion()
	cases := []struct {
		path string
		code int
	}{
		{v + "/logo/favicon.svg", 200},
		{v + "/../tokens.css", 404},
		{v + "/logo/", 404},
		{v + "/fonts/nope.woff2", 404},
		{"x", 404},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		serveBrandAsset(rec, httptest.NewRequest("GET", "/sub/_/brand/"+c.path, nil), c.path)
		if rec.Code != c.code {
			t.Errorf("%s: code %d want %d", c.path, rec.Code, c.code)
		}
		if c.code == 200 {
			if !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("%s: headers %v", c.path, rec.Header())
			}
		}
	}
	rec := httptest.NewRecorder()
	serveBrandAsset(rec, httptest.NewRequest("POST", "/x", nil), v+"/logo/favicon.svg")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", rec.Code)
	}
}

func TestWriteMaybeGzip(t *testing.T) {
	page := []byte(strings.Repeat("<p>vaslid</p>", 200))
	for ae, gz := range map[string]bool{"gzip, deflate, br": true, "br": false, "gzip;q=0": false, "": false} {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept-Encoding", ae)
		writeMaybeGzip(rec, r, page)
		if (rec.Header().Get("Content-Encoding") == "gzip") != gz {
			t.Errorf("%q: gzip=%v", ae, !gz)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%q: cache %q", ae, rec.Header().Get("Cache-Control"))
		}
	}
}
