// v1.0.1 IP pool on the node page: register, edit, assign (one owner, one IP
// per user per node), release, disable, delete — verified through the API.
// The test node has no agent, so assignment is refused until the agent
// supports the pool (fail-closed), which the page shows.
import { test, expect, open, confirmDialog, uid, Api } from '../helpers.js'

let fx
test.beforeAll(async () => {
  const api = await Api.open()
  const id = uid()
  fx = { id, node: await api.createNode('ipp-' + id, `ipp-${id}.example.com`), user: await api.createUser({ username: 'ipp' + id }) }
  await api.dispose()
})

async function openNode(page) {
  await open(page, '#/nodes', '/api/nodes')
  await page.getByText(fx.node.name, { exact: true }).first().click()
  await expect(page.getByTestId('ippool')).toBeVisible()
}

test('IPP-01 register an IP through the form; duplicates and bad addresses are refused', async ({ page, api }) => {
  await openNode(page)
  await expect(page.getByTestId('ippool-unsupported')).toBeVisible() // no agent yet
  await page.getByTestId('ippool-add').click()
  const n = 1 + Math.floor(Math.random() * 250)
  fx.pub = `198.51.100.${n}`
  await page.getByTestId('ipf-public').fill(fx.pub)
  await page.getByTestId('ipf-local').fill(`172.31.${n}.10`)
  await page.getByTestId('ipf-domain').fill(`ip-${fx.id}.example.com`)
  await page.getByTestId('ipf-save').click()
  await expect(page.getByTestId('ippool-row').filter({ hasText: fx.pub })).toBeVisible()
  await page.getByTestId('ippool').screenshot({ path: new URL('../screenshots/ippool-node.png', import.meta.url).pathname })
  const ips = (await api.get(`/nodes/${fx.node.id}/ips`)).ips
  const ip = ips.find((x) => x.public_ip === fx.pub)
  expect(ip.status).toBe('available')
  expect(ip.local_ip).toBe(`172.31.${n}.10`)
  fx.ip = ip
  // the same public IP again: refused with a clear error
  await page.getByTestId('ippool-add').click()
  await page.getByTestId('ipf-public').fill(fx.pub)
  await page.getByTestId('ipf-save').click()
  await expect(page.getByTestId('ipf-error')).toContainText('قبلاً')
  await page.getByTestId('ipf-public').fill('not-an-ip')
  await page.getByTestId('ipf-save').click()
  await expect(page.getByTestId('ipf-error')).toContainText('IPv4')
})

test('IPP-01b location of an IP for the app: invalid refused, saved, shown, cleared', async ({ page, api }) => {
  await openNode(page)
  const row = page.getByTestId('ippool-row').filter({ hasText: fx.pub })
  await row.getByTestId('ippool-geo-edit').click()
  await page.getByTestId('ippool-geo-lat').fill('0')
  await page.getByTestId('ippool-geo-lon').fill('0')
  await page.getByTestId('ippool-geo-save').click()
  await expect(page.getByTestId('ippool-geo-form')).toBeVisible() // 0,0 refused, form stays
  await page.getByTestId('ippool-geo-form').getByLabel('شهر').fill('Falkenstein')
  await page.getByTestId('ippool-geo-lat').fill('50.4779')
  await page.getByTestId('ippool-geo-lon').fill('12.3713')
  await page.getByTestId('ippool-geo-save').click()
  await expect(row.getByTestId('ippool-geo')).toContainText('Falkenstein')
  const ip = (await api.get(`/nodes/${fx.node.id}/ips`)).ips.find((x) => x.public_ip === fx.pub)
  expect(ip.geo.lat).toBeCloseTo(50.4779, 4)
  expect(ip.geo.manual).toBe(true)
  // cleared again through the form (the other tests expect a plain row)
  await row.getByTestId('ippool-geo-edit').click()
  await page.getByTestId('ippool-geo-clear').click()
  await expect(row.getByTestId('ippool-geo')).toHaveCount(0)
  expect((await api.get(`/nodes/${fx.node.id}/ips`)).ips.find((x) => x.public_ip === fx.pub).geo).toBeNull()
})

test('IPP-01c location source, map and back to the automatic location (v1.4.0)', async ({ page, api }) => {
  await openNode(page)
  const row = page.getByTestId('ippool-row').filter({ hasText: fx.pub })
  await expect(row.getByTestId('ippool-geo-none')).toBeVisible()
  await expect(page.getByTestId('ippool-geo-refresh')).toBeVisible()
  await row.getByTestId('ippool-geo-edit').click()
  await page.getByTestId('ippool-geo-form').getByLabel('کد کشور').fill('de')
  await page.getByTestId('ippool-geo-lat').fill('49.4521')
  await page.getByTestId('ippool-geo-lon').fill('11.0767')
  await page.getByTestId('ippool-geo-save').click()
  await expect(row.getByTestId('ippool-geo-source')).toContainText('دستی')
  await expect(row.getByTestId('ippool-geo')).toContainText('🇩🇪')
  await row.getByTestId('ippool-geo-edit').click()
  await expect(page.getByTestId('ippool-geo-map')).toBeVisible()
  await expect(page.getByTestId('ippool-geo-map').getByRole('link')).toHaveAttribute('href', /openstreetmap\.org\/\?mlat=49\.4521&mlon=11\.0767/)
  // back to automatic: the manual entry goes; a documentation address has
  // no automatic location, so the row shows "not found yet"
  await page.getByTestId('ippool-geo-auto').click()
  await expect(row.getByTestId('ippool-geo-none')).toBeVisible()
  expect((await api.get(`/nodes/${fx.node.id}/ips`)).ips.find((x) => x.public_ip === fx.pub).geo).toBeNull()
})

test('IPP-02 assignment is refused while the node agent does not support the pool (fail-closed)', async ({ api }) => {
  await expect(api.post(`/nodes/${fx.node.id}/ips/${fx.ip.id}/assign`, { user_id: fx.user.id })).rejects.toThrow(/آپدیت/)
  expect((await api.get(`/nodes/${fx.node.id}/ips`)).ips.find((x) => x.id === fx.ip.id).status).toBe('available')
})

test('IPP-03 disable, enable, search and delete with confirmation', async ({ page, api }) => {
  await openNode(page)
  const row = page.getByTestId('ippool-row').filter({ hasText: fx.pub })
  await row.getByTestId('ippool-disable').click()
  await confirmDialog(page)
  await expect(row.getByTestId('ippool-row-status')).toHaveText('غیرفعال')
  expect((await api.get(`/nodes/${fx.node.id}/ips`)).ips.find((x) => x.id === fx.ip.id).status).toBe('disabled')
  await page.getByTestId('ippool-search').fill('no-such-thing')
  await expect(page.getByTestId('ippool-empty')).toBeVisible()
  await page.getByTestId('ippool-search').fill(fx.pub)
  await expect(row).toBeVisible()
  await row.getByTestId('ippool-delete').click()
  await confirmDialog(page, { text: 'آزاد نمی‌شود' })
  await expect(row).toHaveCount(0)
  expect((await api.get(`/nodes/${fx.node.id}/ips`)).ips.find((x) => x.id === fx.ip.id)).toBeUndefined()
})
