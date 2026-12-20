import AxeBuilder from '@axe-core/playwright'
import { expect, test, type BrowserContext, type Page } from '@playwright/test'

const capacity = {
  version: 7, max_cpu: 12, max_memory_mb: 8192, max_disk_mb: 65536, max_sandboxes: 10,
  max_per_user: 4, user_cpu: 4, user_memory_mb: 2048, user_disk_mb: 8192,
}
const retention = {
  audit_retention_days: 180, gateway_audit_retention_days: 30,
  audit_retention_locked: false, gateway_audit_retention_locked: false,
}

async function retentionFixture(
  context: BrowserContext,
  initial: typeof capacity & Partial<typeof retention> = { ...capacity, ...retention },
  mode: 'local' | 'server' = 'server',
) {
  let settings = { ...initial }
  let failRead = false
  const updates: unknown[] = []
  const user = { id: 'admin', username: 'admin', admin: true }
  const csrf = 'retention-test-session'
  await context.route('**/api/v1/**', async (route) => {
    const request = route.request()
    const json = (body: unknown, status = 200) => route.fulfill({ json: body, status })
    switch (new URL(request.url()).pathname) {
      case '/api/v1/status': return json({ mode })
      case '/api/v1/local/session':
        expect(request.postDataJSON()).toEqual({ token: 'retention-test-token' })
        return json({ user, csrf })
      case '/api/v1/me': return json({ ...user, csrf, groups: [] })
      case '/api/v1/settings': {
        expect(request.headers()['x-csrf-token']).toBe(csrf)
        if (request.method() === 'GET') return failRead ? json({ error: 'Settings unavailable' }, 503) : json(settings)
        expect(request.method()).toBe('PUT')
        const update = request.postDataJSON()
        updates.push(update)
        if (('audit_retention_days' in update || 'gateway_audit_retention_days' in update) && update.version !== settings.version) {
          return json({ error: 'Settings version changed' }, 409)
        }
        settings = { ...settings, ...update, version: settings.version + 1 }
        return json(settings)
      }
      default: return json([])
    }
  })
  return {
    updates,
    replaceSettings: (current: Partial<typeof settings>) => { settings = { ...settings, ...current } },
    failReads: (fail: boolean) => { failRead = fail },
  }
}

function controls(page: Page) {
  return {
    general: page.getByRole('spinbutton', { name: 'General audit retention (days)' }),
    gateway: page.getByRole('spinbutton', { name: 'Gateway audit retention (days)' }),
    save: page.getByRole('button', { name: 'Save audit retention' }),
    dialog: page.getByRole('dialog', { name: 'Shorten audit retention?' }),
  }
}

test('audit retention submits only changed days and requires confirmation for reductions', async ({ context, page }) => {
  const { updates } = await retentionFixture(context)
  await page.goto('/settings')
  await expect(page.getByRole('heading', { name: 'Audit retention', exact: true })).toBeVisible()
  const { general, gateway, save, dialog } = controls(page)
  const cpu = page.getByLabel('Maximum CPU cores')
  const saved = page.getByRole('status').filter({ hasText: 'Audit retention saved' })
  await expect(general).toHaveValue('180')
  await expect(gateway).toHaveValue('30')
  await expect(save).toBeDisabled()

  for (const invalid of ['', '0', '1.5', '4294967296']) {
    await general.fill(invalid)
    await save.click()
    expect(await general.evaluate((field: HTMLInputElement) => field.validity.valid)).toBe(false)
    expect(updates).toEqual([])
  }
  await cpu.fill('24')
  await general.fill('4294967295')
  await save.click()
  await expect(saved).toBeVisible()
  expect(updates).toEqual([{ version: 7, audit_retention_days: 4294967295 }])
  await expect(cpu).toHaveValue('24')

  await general.fill('90')
  await gateway.fill('15')
  await expect(saved).toHaveCount(0)
  await save.click()
  await expect(dialog).toContainText(/permanently delete/i)
  await expect(dialog).toContainText(/4294967295.*90 days/)
  await expect(dialog).toContainText(/30.*15 days/)
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(dialog).toHaveCount(0)
  await expect(save).toBeFocused()
  expect(updates).toHaveLength(1)

  await save.click()
  await dialog.getByRole('button', { name: 'Shorten and save' }).click()
  await expect(saved).toBeVisible()
  expect(updates[1]).toEqual({ version: 8, audit_retention_days: 90, gateway_audit_retention_days: 15 })
  await expect(save).toBeDisabled()
})

test('local audit retention displays the effective host-managed days on a narrow screen', async ({ context, page }) => {
  const { updates } = await retentionFixture(context, {
    ...capacity, ...retention, audit_retention_days: 75, audit_retention_locked: true,
  }, 'local')
  await page.setViewportSize({ width: 375, height: 812 })
  await page.goto('/settings#token=retention-test-token')
  const { general, gateway, save } = controls(page)
  await expect(general).toHaveValue('75')
  await expect(general).toBeDisabled()
  await expect(general).toHaveAccessibleDescription(/host-managed/i)
  await expect(gateway).toBeEnabled()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(375)
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([])

  await gateway.fill('60')
  await save.click()
  await expect(page.getByRole('status')).toContainText('Audit retention saved')
  expect(updates).toEqual([{ version: 7, gateway_audit_retention_days: 60 }])
})

test('an audit retention conflict discards the stale draft even when reloading fails', async ({ context, page }) => {
  const { updates, replaceSettings, failReads } = await retentionFixture(context)
  await page.goto('/settings')
  const { general, gateway, save, dialog } = controls(page)
  await expect(general).toHaveValue('180')
  await general.fill('60')
  await save.click()
  await expect(dialog).toBeVisible()
  replaceSettings({ version: 8, max_cpu: 16, audit_retention_days: 120, gateway_audit_retention_days: 45 })
  failReads(true)
  await dialog.getByRole('button', { name: 'Shorten and save' }).click()
  await expect(dialog).toHaveCount(0)
  await expect(page.getByRole('alert').filter({ hasText: 'Settings unavailable' }).getByRole('button', { name: 'Retry' })).toBeVisible()
  await expect(save).toHaveCount(0)
  expect(updates).toEqual([{ version: 7, audit_retention_days: 60 }])

  failReads(false)
  await page.getByRole('button', { name: 'Retry', exact: true }).click()
  await expect(general).toHaveValue('120')
  await expect(gateway).toHaveValue('45')
  await expect(page.getByLabel('Maximum CPU cores')).toHaveValue('16')
  await expect(save).toBeDisabled()
  await general.fill('60')
  await save.click()
  await expect(dialog).toContainText(/120.*60 days/)
  await dialog.getByRole('button', { name: 'Shorten and save' }).click()
  await expect(page.getByRole('status')).toContainText('Audit retention saved')
  expect(updates[1]).toEqual({ version: 8, audit_retention_days: 60 })
})

test('capacity settings still save on a server that omits audit retention', async ({ context, page }) => {
  const { updates } = await retentionFixture(context, capacity)
  await page.goto('/settings')
  await page.getByLabel('Maximum CPU cores').fill('24')
  await expect(page.getByRole('heading', { name: 'Audit retention', exact: true })).toHaveCount(0)
  await page.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(page.getByRole('status')).toContainText('Settings saved.')
  expect(updates).toEqual([{
    max_cpu: 24, max_memory_mb: 8192, max_disk_mb: 65536, max_sandboxes: 10,
    max_per_user: 4, user_cpu: 4, user_memory_mb: 2048, user_disk_mb: 8192,
  }])
})
