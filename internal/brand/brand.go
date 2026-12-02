// Package brand holds Vaslid's visual identity: the logo and favicon files,
// the fonts (Vazirmatn for Persian, Inter for English; SIL OFL 1.1, see
// files/fonts/README.md) and the design tokens (files/tokens.css). The SPA
// imports them at build time (web/src/main.js); the Go side (subscription
// page, error pages) serves them from Files. See files/BRAND.md.
package brand

import (
	"embed"
	"html/template"
	"io/fs"
)

//go:embed files/fonts/*.woff2 files/fonts.css files/tokens.css files/logo/*.svg files/logo/*.png files/logo/favicon.ico
var Files embed.FS

// Static is Files rooted at files/ (fonts.css, tokens.css, fonts/, logo/).
var Static, _ = fs.Sub(Files, "files")

// MarkSVG returns the symbol (mono, currentColor) for inline use in pages.
func MarkSVG() template.HTML {
	b, _ := Files.ReadFile("files/logo/vaslid-mark-mono.svg")
	return template.HTML(b) // our own file, embedded at build time
}
