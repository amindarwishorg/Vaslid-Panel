// Nodes page: NODE-01 (list: address, country, name, status light) and
// NODE-04 (sync, install command, SSH, edit, delete). No real node exists in
// the test environment: nodes point at 127.0.0.1:9 and are never enrolled.
import crypto from 'node:crypto'
import fs from 'node:fs'
import { test, expect, open, confirmDialog, patchApi, uid, isApi } from '../helpers.js'

const item = (page, name) => page.getByTestId('node-item').filter({ has: page.getByTestId('node-name').getByText(name, { exact: true }) })
const sha256 = (f) => crypto.createHash('sha256').update(fs.readFileSync(new URL('../../../scripts/' + f, import.meta.url))).digest('hex')

async function openNodes(page) {
  await open(page, '#/nodes', '/api/nodes')
  await expect(page.getByTestId('node-add')).toBeVisible()
}
async function selectNode(page, name) {
  await item(page, name).click()
  await expect(page.getByTestId('node-title')).toHaveText(name)
}

test('NODE-01 node list: name, address, country, status light', async ({ page, api }) => {
  const a = await api.createNode('n01a-' + uid())
  const b = await api.createNode('n01b-' + uid(), '192.0.2.10', 62050)
  await openNodes(page)
  const ia = item(page, a.name)
  await expect(ia.getByTestId('node-addr')).toHaveText('127.0.0.1')
  await expect(ia.getByTestId('node-dot')).toHaveClass(/\bwarn\b/) // pending (never enrolled)
  await expect(item(page, b.name).getByTestId('node-addr')).toHaveText('192.0.2.10')
  await selectNode(page, a.name)
  await expect(page.getByTestId('node-address')).toHaveText('127.0.0.1:9')
  await expect(page.getByTestId('node-status')).toHaveText('در انتظار نصب')
  await expect(item(page, a.name)).toHaveAttribute('aria-current', 'true') // selected
  await expect(item(page, a.name)).toHaveClass(/\bsel\b/)
  await expect(item(page, b.name)).not.toHaveAttribute('aria-current', 'true')

  // country, provider and online/offline need a reporting node: inject them
  const patchNode = (n) => n.id === a.id ? { ...n, status: 'online', country_code: 'DE', country: 'Germany', provider: 'Hetzner' }
    : n.id === b.id ? { ...n, status: 'offline', country_code: 'FI', country: 'Finland' } : n
  await patchApi(page, '/api/nodes', (j) => j.map(patchNode))
  await patchApi(page, `/api/nodes/${a.id}`, (j) => ({ ...j, node: patchNode(j.node) }))
  await openNodes(page)
  await expect(item(page, a.name).getByTestId('node-dot')).toHaveClass(/\bon\b/)
  await expect(item(page, a.name).getByTestId('node-addr')).toHaveText('DE 127.0.0.1')
  await expect(item(page, b.name).getByTestId('node-dot')).toHaveClass(/\boff\b/)
  await expect(item(page, b.name).getByTestId('node-addr')).toHaveText('FI 192.0.2.10')
  await selectNode(page, a.name)
  await expect(page.getByTestId('node-country')).toHaveText('Germany — Hetzner')
  await expect(page.getByTestId('node-status')).toHaveText('آنلاین')
  // the dashboard node list shows the same (flag + country)
  await patchApi(page, '/api/dashboard', (j) => ({ ...j, nodes: j.nodes.map(patchNode) }))
  await open(page, '#/', '/api/dashboard')
  const row = page.getByTestId('dash-node-row').filter({ hasText: a.name })
  await expect(row).toContainText('🇩🇪 Germany')
  await expect(row).toContainText('Hetzner')
  await expect(row.locator('.dot')).toHaveClass(/\bon\b/)
})

test('NODE-02 add node popup with defaults', async ({ page, api }) => {
  await openNodes(page)
  await page.getByTestId('node-add').click()
  const f = page.getByTestId('node-form')
  await expect(f.getByTestId('modal-title')).toHaveText('افزودن نود جدید')
  await expect(f.getByTestId('nf-port')).toHaveValue('62050')
  await expect(f.getByTestId('nf-ratio')).toHaveValue('1')
  const name = 'n02-' + uid()
  await f.getByTestId('nf-name').fill(name)
  await f.getByTestId('nf-address').fill('192.0.2.20')
  await f.getByTestId('nf-port').fill('9')
  await f.getByTestId('nf-save').click()
  await expect(f).toBeHidden()
  await expect(page.getByTestId('node-title')).toHaveText(name) // the new node is selected
  await expect(page.getByTestId('node-address')).toHaveText('192.0.2.20:9')
  const n = (await api.get('/nodes')).find((x) => x.name === name)
  expect(n).toMatchObject({ address: '192.0.2.20', agent_port: 9, usage_ratio: 1 })
})

test('NODE-04 sync of an unreachable node shows the failure, not success', async ({ page, api }) => {
  const n = await api.createNode('n04s-' + uid())
  await openNodes(page)
  await selectNode(page, n.name)
  const r = page.waitForResponse(isApi(`/api/nodes/${n.id}/sync`))
  await page.getByTestId('node-sync').click()
  const body = await (await r).json()
  expect(body.online).toBe(false)
  const res = page.getByTestId('node-sync-result')
  await expect(res).toBeVisible()
  await expect(res).toHaveClass(/\bbad\b/)
  await expect(res).not.toHaveClass(/\bok\b/)
  await expect(res).toContainText('اتصال ناموفق')
  await expect(res).toContainText(body.error)
  await expect(res).not.toContainText('اتصال موفق')
})

test('NODE-04 install command modal: panel URL and checksum-pinned installer', async ({ page, api }) => {
  const n = await api.createNode('n04i-' + uid())
  await openNodes(page)
  await selectNode(page, n.name)
  const r = page.waitForResponse(isApi(`/api/nodes/${n.id}/install-command`))
  await page.getByTestId('node-install').click()
  const body = await (await r).json()
  const m = page.getByTestId('node-install-modal')
  await expect(m.getByTestId('modal-title')).toHaveText('دستور نصب نود')
  // the command carries a one-time enrolment token: only boolean checks, never print it
  const cmd = await m.getByTestId('install-command').textContent()
  const upd = await m.getByTestId('update-command').textContent()
  expect(cmd === body.command, 'modal shows the command returned by the API').toBe(true)
  expect(body.panel_url.startsWith('https://'), 'panel URL is https').toBe(true)
  expect(cmd.includes(`--panel '${body.panel_url}'`), 'command contains the panel URL').toBe(true)
  expect(cmd.includes(`--port ${n.agent_port}`), 'command contains the agent port').toBe(true)
  expect(/releases\/download\/[^/]+\/install-node\.sh/.test(cmd), 'command downloads the release install-node.sh').toBe(true)
  expect(upd.includes('update-node.sh'), 'update command uses update-node.sh').toBe(true)
  if (process.env.VASLID_UI_UNPINNED) {
    // plain `make build`: no release checksum, the command refuses to run
    expect(cmd.includes('development build'), 'dev build command refuses to run').toBe(true)
  } else {
    expect(cmd.includes(`echo "${sha256('install-node.sh')}  $f" | sha256sum -c -`), 'installer sha256 pinned (build with tests/ui/build-panel.sh)').toBe(true)
    expect(upd.includes(`echo "${sha256('update-node.sh')}  $f" | sha256sum -c -`), 'updater sha256 pinned').toBe(true)
    expect(cmd.includes("--proto '=https'"), 'download over https only').toBe(true)
  }
  await expect(m.getByTestId('copy-btn').first()).toBeVisible()
  await m.getByTestId('modal-close').click()
  await expect(m).toBeHidden()
})

test('NODE-04 SSH dialog opens with the node address and defaults', async ({ page, api }) => {
  const n = await api.createNode('n04h-' + uid(), '192.0.2.30')
  await openNodes(page)
  await selectNode(page, n.name)
  await page.getByTestId('node-ssh').click()
  const m = page.getByTestId('node-ssh-modal')
  await expect(m.getByTestId('modal-title')).toHaveText('SSH')
  await expect(m.getByTestId('ssh-username')).toHaveValue('root')
  await expect(m.getByTestId('ssh-port')).toHaveValue('22')
  await expect(m.getByTestId('ssh-address')).toHaveValue('192.0.2.30')
  await expect(m.getByTestId('ssh-address')).toBeDisabled()
  await expect(m.getByTestId('ssh-auth')).toHaveValue('password')
  for (const t of ['نصب خودکار', 'آپدیت', 'ترمینال']) await expect(m.getByRole('button', { name: t, exact: true })).toBeVisible()
  await expect(m.getByRole('button', { name: 'شروع نصب' })).toBeVisible()
  await m.getByRole('button', { name: 'ترمینال', exact: true }).click()
  await expect(m.getByRole('button', { name: 'اجرا' })).toBeDisabled() // no command yet
  await page.keyboard.press('Escape')
  await expect(m).toBeHidden()
})

test('NODE-04 edit node: popup prefilled, saved values shown', async ({ page, api }) => {
  const n = await api.createNode('n04e-' + uid(), '127.0.0.1', 9)
  await openNodes(page)
  await selectNode(page, n.name)
  await page.getByTestId('node-edit').click()
  const f = page.getByTestId('node-form')
  await expect(f.getByTestId('modal-title')).toHaveText('ویرایش نود')
  await expect(f.getByTestId('nf-name')).toHaveValue(n.name)
  await expect(f.getByTestId('nf-address')).toHaveValue('127.0.0.1')
  await expect(f.getByTestId('nf-port')).toHaveValue('9')
  await expect(f.getByTestId('nf-ratio')).toHaveValue('1')
  const renamed = n.name + '-x'
  await f.getByTestId('nf-name').fill(renamed)
  await f.getByTestId('nf-ratio').fill('1.5')
  await f.getByTestId('nf-save').click()
  await expect(f).toBeHidden()
  await expect(page.getByTestId('node-title')).toHaveText(renamed)
  await expect(item(page, renamed)).toHaveCount(1)
  expect(await api.get(`/nodes/${n.id}`).then((d) => d.node)).toMatchObject({ name: renamed, usage_ratio: 1.5 })
})

test('NODE-04 delete node with confirmation', async ({ page, api }) => {
  const n = await api.createNode('n04d-' + uid())
  await openNodes(page)
  await selectNode(page, n.name)
  await page.getByTestId('node-delete').click()
  await confirmDialog(page, { text: `نود «${n.name}» حذف شود؟`, accept: false })
  await expect(item(page, n.name)).toHaveCount(1)
  expect(await api.status(`/nodes/${n.id}`)).toBe(200)
  await page.getByTestId('node-delete').click()
  await confirmDialog(page, { text: `نود «${n.name}» حذف شود؟ هسته‌ها روی این نود غیرفعال می‌شوند.` })
  await expect(page.getByTestId('toast').filter({ hasText: 'نود حذف شد' })).toBeVisible()
  await expect(item(page, n.name)).toHaveCount(0)
  expect(await api.status(`/nodes/${n.id}`)).toBe(404)
})
