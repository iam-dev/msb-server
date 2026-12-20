import AxeBuilder from '@axe-core/playwright'
import { expect, test, type BrowserContext } from '@playwright/test'

const events = Array.from({ length: 1002 }, (_, index) => {
  const sequence = 1002 - index
  return {
    id: `event-${sequence}`,
    time: 1773915600,
    actor: 'administrator',
    action: 'sandbox.start',
    target: `sandbox-${sequence}`,
    outcome: 'allow',
    reason: 'ready',
    versions: sequence === 1 ? { policy: 'policy%_+@v17', image: 'sha256:0123' } : {},
  }
})

async function auditFixture(context: BrowserContext, secondOrigin?: string) {
  const requests: { origin: string; query: URLSearchParams }[] = []
  let retained = events
  await context.route('**/api/v1/**', async (route) => {
    const url = new URL(route.request().url())
    const json = (body: unknown, status = 200) => route.fulfill({ json: body, status })
    switch (url.pathname) {
      case '/api/v1/status': return json({ mode: 'server' })
      case '/api/v1/me': return json({ id: 'admin', username: 'admin', admin: true, groups: [], csrf: url.origin })
      case '/api/v1/overview': return json({ runtime: 'demo', refusals: [] })
      case '/api/v1/sandboxes': return json([])
      case '/api/v1/audit': {
        const query = url.searchParams
        requests.push({ origin: url.origin, query })
        const available = url.origin === secondOrigin ? [{ ...events[0], target: 'second-instance-sandbox' }] : retained
        const before = query.get('before')
        const cursorIndex = available.findIndex((event) => event.id === before)
        if (before && cursorIndex === -1) return json({ error: 'Audit cursor is invalid or expired' }, 400)
        const term = query.get('q')?.toLowerCase() ?? ''
        const limit = Number(query.get('limit') ?? 1000)
        const matching = available.slice(cursorIndex + 1).filter((event) => JSON.stringify(event).toLowerCase().includes(term))
        return json(matching.slice(0, limit))
      }
      default: return json([])
    }
  })
  return { requests, expire: (id: string) => { retained = retained.filter((event) => event.id !== id) } }
}

test('paginates by event ID and searches retained events with their version references', async ({ context, page }) => {
  const { requests } = await auditFixture(context)
  await page.goto('/audit')

  const log = page.getByRole('table', { name: 'Audit event log' })
  const rows = log.getByRole('rowgroup').last().getByRole('row')
  const older = page.getByRole('button', { name: 'Older events' })
  const search = page.getByRole('searchbox', { name: 'Search audit events' })

  await expect(rows.first()).toContainText('sandbox-1002')
  const pageSize = await rows.count()
  expect(pageSize).toBeLessThan(1000)
  expect(pageSize).toBeGreaterThan(0)
  expect(requests[0].query.has('before')).toBe(false)
  await older.click()
  await expect(rows.first()).toContainText(events[pageSize].target)
  await expect(rows.filter({ hasText: 'sandbox-1002' })).toHaveCount(0)
  expect(requests.at(-1)?.query.get('before')).toBe(events[pageSize - 1].id)

  await search.fill('  POLICY%_+  ')
  await search.press('Enter')
  await expect(rows).toHaveCount(1)
  await expect(rows.first()).toContainText('sandbox-1')
  expect(requests.at(-1)?.query.get('q')).toBe('POLICY%_+')
  expect(requests.at(-1)?.query.has('before')).toBe(false)
  await expect(log.getByRole('columnheader', { name: 'Versions' })).toBeVisible()
  await expect(rows.first().getByRole('listitem').filter({ hasText: 'policy policy%_+@v17' })).toBeVisible()
  await expect(rows.first().getByRole('listitem').filter({ hasText: 'image sha256:0123' })).toBeVisible()
  await expect(older).toBeDisabled()
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([])

  await search.fill('missing event')
  await page.getByRole('button', { name: 'Search', exact: true }).click()
  await expect(page.getByText('No matching events', { exact: true })).toBeVisible()

  await page.getByRole('button', { name: 'Reset search' }).click()
  await expect(search).toHaveValue('')
  await expect(rows.first()).toContainText('sandbox-1002')
  await expect(page.getByRole('button', { name: 'Newest events' })).toBeDisabled()
})

test('caps the trimmed search at 256 Unicode characters', async ({ context, page }) => {
  const { requests } = await auditFixture(context)
  await page.goto('/audit')
  const search = page.getByRole('searchbox', { name: 'Search audit events' })
  const submit = page.getByRole('button', { name: 'Search', exact: true })
  const term = '🐙'.repeat(256)

  await search.fill(`  ${term}  `)
  await submit.click()
  await expect(page.getByText('No matching events', { exact: true })).toBeVisible()
  expect(requests.at(-1)?.query.get('q')).toBe(term)

  await search.fill(term + '🐙')
  await expect(search).toHaveAttribute('aria-invalid', 'true')
  await expect(page.getByRole('alert')).toHaveText('Enter up to 256 characters.')
  await expect(submit).toBeDisabled()
})

test('recovers from an expired audit cursor', async ({ context, page }) => {
  const { expire } = await auditFixture(context)
  await page.goto('/audit')
  const log = page.getByRole('table', { name: 'Audit event log' })
  const rows = log.getByRole('rowgroup').last().getByRole('row')
  await expect(rows.first()).toContainText('sandbox-1002')
  const pageSize = await rows.count()
  const cursor = events[pageSize - 1]
  expire(cursor.id)

  await page.getByRole('button', { name: 'Older events' }).click()
  await expect(page.getByRole('alert')).toContainText('Audit cursor is invalid or expired')
  await expect(log).toHaveCount(0)
  await page.getByRole('button', { name: 'Newest events' }).click()
  await expect(rows.first()).toContainText('sandbox-1002')
  await expect(rows.filter({ hasText: cursor.target })).toHaveCount(0)
  await expect(page.getByRole('alert')).toHaveCount(0)
})

test('resets audit search and paging when switching instances', async ({ context, page, baseURL }) => {
  const second = new URL(baseURL!)
  second.port = String(Number(second.port) + 1)
  const { requests } = await auditFixture(context, second.origin)
  await page.goto('/audit')
  const search = page.getByRole('searchbox', { name: 'Search audit events' })
  const log = page.getByRole('table', { name: 'Audit event log' })
  await expect(log).toBeVisible()
  await search.fill('sandbox-')
  await search.press('Enter')
  await expect.poll(() => requests.at(-1)?.query.get('q')).toBe('sandbox-')
  await page.getByRole('button', { name: 'Older events' }).click()
  await expect.poll(() => requests.at(-1)?.query.has('before')).toBe(true)

  await page.getByRole('button', { name: 'Switch instance' }).click()
  await page.getByRole('button', { name: 'Add instance' }).click()
  await page.getByLabel('Instance name').fill('Second team')
  await page.getByLabel('Instance address').fill(second.origin)
  await page.getByRole('button', { name: 'Save instance' }).click()
  await page.getByRole('button', { name: `Second team ${second.origin}`, exact: true }).click()
  await expect(page).toHaveURL(`${second.origin}/`)
  await page.getByRole('link', { name: 'Audit', exact: true }).click()

  await expect(search).toHaveValue('')
  await expect(log.getByRole('row', { name: /second-instance-sandbox/ })).toBeVisible()
  await expect(log.getByRole('row', { name: /sandbox-1002/ })).toHaveCount(0)
  const latest = requests.at(-1)
  expect(latest?.origin).toBe(second.origin)
  expect(latest?.query.has('q')).toBe(false)
  expect(latest?.query.has('before')).toBe(false)
})

test('only the unfiltered first page polls for new audit events', async ({ context, page }) => {
  const { requests } = await auditFixture(context)
  await page.clock.install()
  await page.goto('/audit')
  await expect(page.getByText('sandbox-1002', { exact: true })).toBeVisible()
  await page.clock.fastForward(11000)
  await expect.poll(() => requests.length).toBeGreaterThan(1)
  const search = page.getByRole('searchbox', { name: 'Search audit events' })
  await search.fill('no matching retained event')
  await search.press('Enter')
  await expect(page.getByText('No matching events', { exact: true })).toBeVisible()
  const searches = () => requests.filter(({ query }) => query.has('q')).length
  expect(searches()).toBe(1)
  await page.clock.fastForward(11000)
  await search.press('Enter')
  await expect.poll(searches).toBe(2)
  await expect(page.getByText('No matching events', { exact: true })).toBeVisible()
  expect(searches()).toBe(2)
})
