// DASH-05..09: server resources on the dashboard, refreshed every 5 s.
// Each requirement is checked twice: against the real /api/dashboard data of
// the running panel (whatever the host reports) and against fixed values
// injected into the response, so formatting is asserted exactly.
import { test, expect, GiB, toFa, formatBytes, formatRate, pct, duration, apiPath, open } from '../helpers.js'

const linux = process.platform === 'linux' // telemetry reads /proc (Linux only)

/** Track the latest real /api/dashboard response of a page. */
function trackDashboard(page) {
  const seen = { latest: null, times: [] }
  page.on('response', async (r) => {
    if (apiPath(r.url()) !== '/api/dashboard' || !r.ok()) return
    seen.times.push(Date.now())
    try { seen.latest = await r.json() } catch { /* page closed */ }
  })
  return seen
}

/** Serve /api/dashboard with fixed system stats (sys may be a function of the call number). */
async function mockSystem(page, api, sys) {
  const real = await api.get('/dashboard')
  let n = 0
  await page.route((u) => u.pathname === '/api/dashboard', (route) => {
    n++
    const s = typeof sys === 'function' ? sys(n) : sys
    return route.fulfill({ json: { ...real, system: { ...real.system, ...s } } })
  })
}

async function openDashboard(page) {
  await open(page, '#/')
  await expect(page.getByTestId('dash-cpu-percent')).toBeVisible()
}

test('DASH-05 CPU usage percent and core count', async ({ page, api }) => {
  await mockSystem(page, api, { cpu_percent: 37, cpu_cores: 8 })
  await openDashboard(page)
  await expect(page.getByTestId('dash-cpu-percent')).toHaveText('۳۷٪')
  await expect(page.getByTestId('dash-cpu-cores')).toHaveText('۸ هسته')
  await expect(page.getByTestId('dash-cpu-bar').locator('i')).toHaveAttribute('style', /width: 37%/)
  await expect(page.getByTestId('dash-cpu-bar')).not.toHaveClass(/warn|bad/)

  // real data of the panel host
  await page.unrouteAll()
  const seen = trackDashboard(page)
  await openDashboard(page)
  await expect.poll(() => seen.latest).not.toBeNull()
  expect(seen.latest.system.cpu_cores, 'the host reports its core count').toBeGreaterThan(0)
  await expect.poll(async () => (await page.getByTestId('dash-cpu-cores').textContent()).trim())
    .toBe(`${toFa(seen.latest.system.cpu_cores)} هسته`)
  await expect.poll(async () => (await page.getByTestId('dash-cpu-percent').textContent()).trim() === `${toFa(seen.latest.system.cpu_percent ?? 0)}٪`).toBe(true)
})

test('DASH-05 CPU bar turns red above 90 %', async ({ page, api }) => {
  await mockSystem(page, api, { cpu_percent: 95, cpu_cores: 2 })
  await openDashboard(page)
  await expect(page.getByTestId('dash-cpu-percent')).toHaveText('۹۵٪')
  await expect(page.getByTestId('dash-cpu-bar')).toHaveClass(/bad/)
})

test('DASH-06 memory percent and RAM size', async ({ page, api }) => {
  await mockSystem(page, api, { mem_used: 3.5 * GiB, mem_total: 8 * GiB })
  await openDashboard(page)
  await expect(page.getByTestId('dash-mem-percent')).toHaveText('۴۴٪')
  await expect(page.getByTestId('dash-mem-size')).toHaveText('3.50 GB / 8.00 GB')
  await expect(page.getByTestId('dash-mem-bar').locator('i')).toHaveAttribute('style', /width: 44%/)

  await page.unrouteAll()
  const seen = trackDashboard(page)
  await openDashboard(page)
  await expect.poll(() => seen.latest).not.toBeNull()
  if (linux) expect(seen.latest.system.mem_total, 'RAM size reported on Linux').toBeGreaterThan(0)
  await expect.poll(async () => {
    const s = seen.latest.system
    return (await page.getByTestId('dash-mem-size').textContent()).trim() === `${formatBytes(s.mem_used)} / ${formatBytes(s.mem_total)}` &&
      (await page.getByTestId('dash-mem-percent').textContent()).trim() === `${toFa(pct(s.mem_used, s.mem_total))}٪`
  }).toBe(true)
})

test('DASH-07 disk percent and size', async ({ page, api }) => {
  await mockSystem(page, api, { disk_used: 120 * GiB, disk_total: 480 * GiB })
  await openDashboard(page)
  await expect(page.getByTestId('dash-disk-percent')).toHaveText('۲۵٪')
  await expect(page.getByTestId('dash-disk-size')).toHaveText('120.00 GB / 480.00 GB')

  await page.unrouteAll()
  const seen = trackDashboard(page)
  await openDashboard(page)
  await expect.poll(() => seen.latest).not.toBeNull()
  expect(seen.latest.system.disk_total, 'disk size of the panel host').toBeGreaterThan(0)
  await expect.poll(async () => {
    const s = seen.latest.system
    return (await page.getByTestId('dash-disk-size').textContent()).trim() === `${formatBytes(s.disk_used)} / ${formatBytes(s.disk_total)}` &&
      (await page.getByTestId('dash-disk-percent').textContent()).trim() === `${toFa(pct(s.disk_used, s.disk_total))}٪`
  }).toBe(true)
  expect(await page.getByTestId('dash-disk-size').textContent()).toMatch(/^\d+(\.\d\d)? (B|KB|MB|GB|TB|PB) \/ \d+\.\d\d (KB|MB|GB|TB|PB)$/)
})

test('DASH-08 live download and upload rate', async ({ page, api }) => {
  await mockSystem(page, api, { net_rx_rate: 1536000, net_tx_rate: 512 })
  await openDashboard(page)
  await expect(page.getByTestId('dash-net-down')).toHaveText('↓ 1.46 MB/s')
  await expect(page.getByTestId('dash-net-up')).toHaveText('↑ 512 B/s')

  await page.unrouteAll()
  const seen = trackDashboard(page)
  await openDashboard(page)
  await expect.poll(() => seen.latest).not.toBeNull()
  await expect.poll(async () => {
    const s = seen.latest.system
    return (await page.getByTestId('dash-net-down').textContent()).trim() === `↓ ${formatRate(s.net_rx_rate)}` &&
      (await page.getByTestId('dash-net-up').textContent()).trim() === `↑ ${formatRate(s.net_tx_rate)}`
  }).toBe(true)
})

test('DASH-09 uptime in days/hours, refreshed every 5 s', async ({ page, api }) => {
  // the dashboard polls /api/dashboard every 5 s and re-renders the new values
  await mockSystem(page, api, (n) => ({ uptime_sec: 90061 + (n - 1) * 5, cpu_percent: 10 + n }))
  await openDashboard(page)
  await expect(page.getByTestId('dash-uptime')).toHaveText('۱ روز ۱ ساعت ۱ دقیقه ۱ ثانیه')
  const t0 = Date.now()
  await expect(page.getByTestId('dash-uptime')).toHaveText('۱ روز ۱ ساعت ۱ دقیقه ۶ ثانیه', { timeout: 7000 })
  expect(Date.now() - t0, 'refreshed within ~6 s').toBeLessThan(6500)
  await expect(page.getByTestId('dash-cpu-percent')).toHaveText('۱۲٪') // other values refresh too

  // real panel: a second request ~5 s after the first, UI shows its uptime
  await page.unrouteAll()
  const seen = trackDashboard(page)
  await openDashboard(page)
  await expect.poll(() => seen.times.length, { timeout: 7000 }).toBeGreaterThanOrEqual(2)
  const gap = seen.times[1] - seen.times[0]
  expect(gap, 'poll interval').toBeGreaterThan(4000)
  expect(gap, 'poll interval').toBeLessThan(6500)
  await expect.poll(async () => (await page.getByTestId('dash-uptime').textContent()).trim() === duration(seen.latest.system.uptime_sec)).toBe(true)
  if (linux) expect(seen.latest.system.uptime_sec, 'host uptime on Linux').toBeGreaterThan(0)
  await expect(page.getByText('(۵s)')).toBeVisible()
})
