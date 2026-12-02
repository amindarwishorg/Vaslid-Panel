// Guards the English translation: every Persian string literal in the UI
// source must have an English entry, and no Persian may be hard-coded in a
// template outside t().
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { en } from './i18n.js'

const srcDir = join(dirname(fileURLToPath(import.meta.url)), '..')
const FA = /[؀-ۿ]/

// Values that are intentionally Persian in both languages (language switch
// label, Persian digit table, Arabic decimal separator accepted as input).
const ALLOW = new Set(['فارسی', '۰۱۲۳۴۵۶۷۸۹', '٫'])

function walk(dir, out = []) {
  for (const n of readdirSync(dir)) {
    const p = join(dir, n)
    if (statSync(p).isDirectory()) walk(p, out)
    else if (/\.(vue|js)$/.test(n) && !/\.test\.js$/.test(n) && relative(srcDir, p) !== join('lib', 'i18n.js')) out.push(p)
  }
  return out
}

const unescape = (s) => s.replace(/\\(?:u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([\s\S]))/g, (m, a, b, c, ch) =>
  a ? String.fromCodePoint(parseInt(a, 16)) : b ? String.fromCharCode(parseInt(b, 16)) : c ? String.fromCharCode(parseInt(c, 16))
    : ch === 'n' ? '\n' : ch === 't' ? '\t' : ch === 'r' ? '\r' : ch)

const lineOf = (text, idx) => text.slice(0, idx).split('\n').length

/** Tokenise JS: returns string literals ({q, value, idx}); comments and regex literals are skipped. */
function scanJS(text, base = 0) {
  const lits = []
  let i = 0
  while (i < text.length) {
    const c = text[i], n = text[i + 1]
    if (c === '/' && n === '/') { while (i < text.length && text[i] !== '\n') i++; continue }
    if (c === '/' && n === '*') { const e = text.indexOf('*/', i + 2); i = e < 0 ? text.length : e + 2; continue }
    if (c === '`') {
      // template literal: static parts must not hold Persian; ${...} is scanned as code
      let j = i + 1, stat = ''
      while (j < text.length && text[j] !== '`') {
        if (text[j] === '\\') { stat += text.slice(j, j + 2); j += 2; continue }
        if (text[j] === '$' && text[j + 1] === '{') {
          let d = 1, k = j + 2
          while (k < text.length && d > 0) { if (text[k] === '{') d++; else if (text[k] === '}') d--; k++ }
          lits.push(...scanJS(text.slice(j + 2, k - 1), base + j + 2))
          j = k; continue
        }
        stat += text[j++]
      }
      lits.push({ q: '`', value: unescape(stat), idx: base + i })
      i = j + 1; continue
    }
    if (c === "'" || c === '"') {
      let j = i + 1
      while (j < text.length && text[j] !== c) { if (text[j] === '\\') j++; else if (c !== '`' && text[j] === '\n') break; j++ }
      lits.push({ q: c, value: unescape(text.slice(i + 1, j)), idx: base + i })
      i = j + 1; continue
    }
    if (c === '/' && /[=(,:;!&|?{}[\n]\s*$/.test(text.slice(Math.max(0, i - 8), i))) {
      let j = i + 1, cls = false
      while (j < text.length && text[j] !== '\n' && (cls || text[j] !== '/')) { if (text[j] === '\\') j++; else if (text[j] === '[') cls = true; else if (text[j] === ']') cls = false; j++ }
      i = j + 1; continue
    }
    i++
  }
  return lits
}

function sections(file, text) {
  if (!file.endsWith('.vue')) return { script: [{ text, base: 0 }], template: null }
  const script = [], re = /<script\b[^>]*>([\s\S]*?)<\/script>/g
  let m
  while ((m = re.exec(text))) script.push({ text: m[1], base: m.index + m[0].indexOf(m[1]) })
  const ts = text.indexOf('<template>'), te = text.lastIndexOf('</template>')
  const template = ts >= 0 ? { text: text.slice(ts + 10, te), base: ts + 10 } : null
  return { script, template }
}

const missing = [], raw = [], badQuote = []
for (const file of walk(srcDir)) {
  const text = readFileSync(file, 'utf8'), rel = relative(srcDir, file)
  const { script, template } = sections(file, text)
  const lits = script.flatMap((s) => scanJS(s.text, s.base))
  if (template) {
    // single-quoted literals inside template expressions: t('..'), {a: '..'}
    const re = /'((?:[^'\\\n]|\\.)*)'/g
    let m
    while ((m = re.exec(template.text))) lits.push({ q: "'", value: unescape(m[1]), idx: template.base + m.index })
    // anything Persian left after blanking those literals and HTML comments is raw text
    const blank = (c) => c.replace(/[^\n]/g, ' ')
    const rest = template.text.replace(/>\s*فارسی\s*</g, blank).replace(/<!--[\s\S]*?-->/g, blank).replace(re, blank)
    const rr = /[^\n]*[\u0600-\u0669\u066B-\u06EF\u06FA-\u06FF][^\n]*/g
    while ((m = rr.exec(rest))) raw.push(`${rel}:${lineOf(text, template.base + m.index)}: ${m[0].trim().slice(0, 80)}`)
  }
  for (const l of lits) {
    if (!FA.test(l.value)) continue
    const where = `${rel}:${lineOf(text, l.idx)}`
    if (l.q !== "'") { badQuote.push(`${where}: ${l.q}${l.value.slice(0, 60)}${l.q}`); continue }
    if (!(l.value in en) && !ALLOW.has(l.value)) missing.push(`${where}: ${l.value}`)
  }
}

test('every Persian string literal has an English translation', () => {
  assert.deepEqual(missing, [], `untranslated:\n${missing.join('\n')}`)
})

test('no Persian text in templates outside t()', () => {
  assert.deepEqual(raw, [], `raw template text:\n${raw.join('\n')}`)
})

test('Persian only in single-quoted literals (double/backtick strings are not looked up)', () => {
  assert.deepEqual(badQuote, [], `use single quotes inside t():\n${badQuote.join('\n')}`)
})

test('English values are non-empty and contain no Persian', () => {
  const bad = Object.entries(en).filter(([, v]) => typeof v !== 'string' || v.trim() === '' || FA.test(v)).map(([k]) => k)
  assert.deepEqual(bad, [])
})
