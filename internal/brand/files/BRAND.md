# Vaslid brand guide

Vaslid (وصلید, roughly "get connected") is a multi-node VPN management panel.

## Concept: the route mark

The mark is a "V" drawn as one route. It starts at an **open ring** (you, not
yet connected), dips down (the tunnel that goes under the restriction) and
rises to a **solid node** (the open internet, reached). The ring and the node
are the two endpoints of a secure link; the destination node is the one spot of
warm accent colour, the "connected" signal. Read as a whole, it is a letter V,
a network path between two nodes, and a way around a barrier. The mark avoids
padlocks, shields, globes and wifi arcs.

Geometry (48 × 48 grid): stroke 6.4, origin ring r 4.2 with stroke 3.6,
destination node r 6. All parts are circles and straight lines, and the mark
reads as a single colour.

## Colours

| Role | Light | Dark theme | Verified contrast (WCAG 2.x) |
|---|---|---|---|
| Primary | `#0B77A0` | `#38C6E0` | white text on `#0B77A0` **5.05:1** · `#0B77A0` on white 5.05:1, on `#F6F8FB` 4.74:1, on near-black `#0B1220` 3.71:1 (UI/large) · `#0B1220` text on `#38C6E0` **9.20:1** · `#38C6E0` on `#0B1220` 9.20:1, on `#131C2E` 8.37:1 |
| Primary hover | `#085F80` | `#6FD8EA` | 7.10:1 on white · 11.31:1 on `#0B1220` |
| Primary soft (tint) | `#EDF7FA` | `#0E2A38` | primary text on it 4.64:1 / 7.34:1 |
| Accent ("connected") | `#E8553A` | `#FF8A65` | `#E8553A` on white 3.63:1 (graphics and large text only), on `#0B1220` 5.16:1 · `#0B1220` text on `#E8553A` 5.16:1 · `#FF8A65` on `#131C2E` 7.36:1, `#0B1220` on it 8.09:1 |
| Accent as text | `#B93A22` | `#FF8A65` | 5.69:1 on white |
| Gradient (mark) | `#0A8FA3` → `#1E56C8` | `#3CE0D2` → `#5B8CFF` | ends on white 3.84:1 / 6.52:1 · on `#0B1220` 11.40:1 / 5.92:1 |
| Background | `#F6F8FB` | `#0B1220` | |
| Surface | `#FFFFFF` | `#131C2E` | |
| Text | `#0B1220` | `#EAF0F7` | 18.72:1 on white, 17.60:1 on bg · 16.32:1 on bg, 14.84:1 on surface |
| Muted text | `#526079` | `#9AA8BD` | 6.35:1 on white · 7.06:1 on surface |
| Border (decorative) | `#DCE3EC` | `#2A3650` | for dividers only |
| Border (controls) | `#7C8BA1` | `#64748B` | 3.46:1 on white · 3.58:1 on surface |
| Success | `#15803D` | `#4ADE80` | 5.02:1 on white (white text on it 5.02:1) · 9.77:1 on surface |
| Warning | `#B45309` | `#FBBF24` | 5.02:1 on white · 10.20:1 on surface |
| Danger | `#C62828` | `#F87171` | 5.62:1 on white · 6.16:1 on surface |

The tokens live in `tokens.css` as `--brand-*`, `--radius*`, `--shadow*` and
`--space-*`. Light values are on `:root`. Dark values apply with
`[data-theme="dark"]`, or with `prefers-color-scheme: dark` when no
`data-theme="light"` is set.

## Typography

- Persian UI text: **Vazirmatn** (variable, wght 100–900). Latin text and
  Western digits: **Inter** (variable, wght 300–800). Monospace: the system
  stack only.
- `fonts.css` defines the `@font-face` rules with `unicode-range`, so a mixed
  fa/en string uses each font for its own script. Use `var(--font-ui)`
  (Persian first by default), `var(--font-fa)`, `var(--font-en)` or
  `var(--font-mono)`.
- Wordmark: "Vaslid" in Inter Display (opsz 32) weight 650 at −1.2% tracking,
  converted to outlines. Do not retype it in a live font.

## Usage

- **Clear space:** keep at least the diameter of the destination node
  (¼ of the mark height) free on every side of the mark or the logo.
- **Minimum size:** full logo 24 px tall (about 81 px wide) on screen; mark 20 px.
  Below 20 px use `favicon.svg` / `favicon-*.png`, the tile version with
  heavier strokes.
- **Backgrounds:** `vaslid-logo.svg` / `vaslid-mark.svg` go on white or light
  surfaces. `*-dark.svg` go on `#0B1220`-like surfaces. On photos or brand
  colour use `*-mono.svg`, which takes `currentColor` (for example white on
  `--brand-primary`).
- **README:** `vaslid-logo-1200x300.png` (light) and
  `vaslid-logo-dark-1200x300.png` (dark), inside `<picture>` with
  `prefers-color-scheme`.

**Do:** use the supplied files; keep the accent only on the destination node;
use mono when a single colour is required; align the wordmark baseline as
supplied.

**Don't:** recolour the ring and the node differently from the files;
rotate, skew, outline or add shadows/glows; place the colour logo on
mid-tone backgrounds; rebuild the wordmark in another font; put the mark
inside a shield, a padlock or a globe; animate the route in a way that
reverses its direction (ring → node).

## Files

```
files/
  BRAND.md            this guide
  tokens.css          design tokens (light, dark, prefers-color-scheme)
  fonts.css           @font-face + --font-fa/--font-en/--font-ui/--font-mono
  fonts/              Vazirmatn-Variable.woff2, Inter-Variable.woff2,
                      OFL-Vazirmatn.txt, OFL-Inter.txt, README.md (sources, sha256)
  logo/
    vaslid-logo.svg           mark + wordmark, light backgrounds
    vaslid-logo-dark.svg      mark + wordmark, dark backgrounds
    vaslid-logo-mono.svg      single colour (currentColor)
    vaslid-mark.svg           symbol, light backgrounds
    vaslid-mark-dark.svg      symbol, dark backgrounds
    vaslid-mark-mono.svg      symbol, currentColor
    favicon.svg               32-grid tile tuned for 16/32 px
    favicon.ico               16, 32, 48
    favicon-16.png, favicon-32.png
    apple-touch-icon.png      180×180, opaque, full-bleed (iOS rounds the corners)
    icon-192.png, icon-512.png  PWA/manifest icons (rounded tile, transparent corners)
    vaslid-logo-1200x300.png, vaslid-logo-dark-1200x300.png  README banners
```
