# Fonts

Both families are licensed under the SIL Open Font License 1.1 (license texts
with copyright lines: `OFL-Vazirmatn.txt`, `OFL-Inter.txt`). The OFL allows
bundling, embedding and redistributing the fonts with the panel; the files must
not be sold on their own, and a modified version must not use the Reserved
Font Name of the original (neither upstream reserves one).

## Vazirmatn — `Vazirmatn-Variable.woff2`

- Source: https://github.com/rastikerdar/vazirmatn
- Release: tag `v33.003`, asset `vazirmatn-v33.003.zip`
  (sha256 `0a9afd41967e6f57096a56a181a23f81a2b999b62f1f2a4e4b26736580854fdb`)
- Upstream file: `fonts/webfonts/Vazirmatn[wght].woff2` (font version 33.003,
  axis wght 100–900)
  sha256 `4e3fa217d38fdafc1fea4414ceb58ca5e662cf0ab5fa735a8c8c20e8b42cad92`
- Shipped file: shipped unchanged, renamed only (111,152 bytes).
  sha256 `4e3fa217d38fdafc1fea4414ceb58ca5e662cf0ab5fa735a8c8c20e8b42cad92`
- Not subset: the full file is already ~109 KB and contains everything the
  Persian UI needs (Arabic/Persian letters, ZWNJ/ZWJ, Persian and
  Arabic-Indic digits, presentation forms); a subset would save little and risk
  losing shaping data.
- `OFL-Vazirmatn.txt` = upstream `OFL.txt` from the same release.

## Inter — `Inter-Variable.woff2`

- Source: https://github.com/rsms/inter
- Release: tag `v4.1`, asset `Inter-4.1.zip`
  (sha256 `9883fdd4a49d4fb66bd8177ba6625ef9a64aa45899767dde3d36aa425756b11e`)
- Upstream file: `web/InterVariable.woff2` (font version 4.001, axes
  opsz 14–32, wght 100–900, 352,240 bytes)
  sha256 `693b77d4f32ee9b8bfc995589b5fad5e99adf2832738661f5402f9978429a8e3`
- Shipped file: 95,396 bytes, axis wght 300–800 (default 400), opsz pinned to 14
  (text optical size)
  sha256 `c1b751a0007ba580058c56374512ac56ad47c26983da29f895ba1156524d668c`
- `OFL-Inter.txt` = upstream `LICENSE.txt` from the same release.

Commands used (fonttools 4.60.2 with brotli, Python 3.9):

```sh
# 1. pin the optical-size axis to text size and limit weights to 300..800
fonttools varLib.instancer InterVariable.woff2 opsz=14 wght=300:800 -o inter-inst.ttf

# 2. subset to Latin, Latin Extended-A/B, punctuation, currency, arrows, math
pyftsubset inter-inst.ttf \
  --unicodes="U+0000-00FF,U+0100-017F,U+0180-024F,U+02BB-02BC,U+02C6-02C7,U+02D8-02DD,U+0300-0304,U+0306-0308,U+030A-030C,U+0326-0328,U+1E9E,U+2000-206F,U+20A0-20C0,U+2100-2122,U+2190-2199,U+2212,U+2215,U+2219,U+221E,U+2248,U+2260,U+2264-2265,U+2713,U+2715,U+FEFF,U+FFFD" \
  --layout-features="kern,liga,calt,ccmp,locl,mark,mkmk,tnum,case,frac,sups,subs,ordn,zero,cv11,ss01,ss02" \
  --flavor=woff2 --output-file=Inter-Variable.woff2
```

Kept OpenType features: kerning, contextual alternates, mark positioning,
tabular numbers (`tnum`, useful for tables of traffic and dates), case-sensitive
forms, fractions, superscript/subscript, ordinals, slashed zero (`zero`), and the
`cv11`/`ss01`/`ss02` alternates.

## Usage

`../fonts.css` declares both `@font-face` rules (with `font-display: swap`
and a separate `unicode-range` for each script) and the CSS variables
`--font-fa`, `--font-en`, `--font-ui` and `--font-mono`.
