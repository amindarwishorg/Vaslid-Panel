import { test } from 'node:test'
import assert from 'node:assert/strict'
import { toJalali, toGregorian, parseJalali, monthLength, firstWeekday } from './jalali.js'
import { formatBytes, parseGB } from './format.js'

test('known dates match the server implementation', () => {
  assert.deepEqual(toJalali(2024, 3, 20), [1403, 1, 1])
  assert.deepEqual(toJalali(2026, 11, 22), [1405, 9, 1])
  assert.deepEqual(toGregorian(1403, 12, 30), [2025, 3, 20])
  assert.equal(monthLength(1404, 12), 29)
  assert.equal(monthLength(1403, 12), 30)
})

test('round trip over 60 years', () => {
  const start = new Date(1990, 0, 1)
  for (let i = 0; i < 365 * 60; i += 3) {
    const d = new Date(start.getTime() + i * 86400000)
    const [jy, jm, jd] = toJalali(d.getFullYear(), d.getMonth() + 1, d.getDate())
    const [gy, gm, gd] = toGregorian(jy, jm, jd)
    assert.deepEqual([gy, gm, gd], [d.getFullYear(), d.getMonth() + 1, d.getDate()])
  }
})

test('parse accepts Persian digits and rejects invalid dates', () => {
  assert.ok(parseJalali('۱۴۰۵/۰۹/۰۱'))
  assert.equal(parseJalali('1404/12/30'), null)
  assert.equal(parseJalali('garbage'), null)
  // 1 Farvardin 1403 was a Wednesday -> index 4 (Sat=0)
  assert.equal(firstWeekday(1403, 1), 4)
})

test('format helpers', () => {
  assert.equal(formatBytes(0), '0 B')
  assert.equal(formatBytes(1536), '1.50 KB')
  assert.equal(formatBytes(10 * 1024 ** 3), '10.00 GB')
  assert.equal(parseGB(''), 0)
  assert.equal(parseGB('۲.۵'), 2.5)
})
