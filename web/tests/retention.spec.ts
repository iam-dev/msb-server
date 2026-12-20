import AxeBuilder from '@axe-core/playwright'
import { expect, test, type BrowserContext, type Page } from '@playwright/test'

const capacity = {
  max_cpu: 12, max_memory_mb: 8192, max_disk_mb: 65536, max_sandboxes: 10,
  max_per_user: 4, user_cpu: 4, user_memory_mb: 2048, user_disk_mb: 8192,
}
const retention = {
  version: 7, audit_retention_days: 180, gateway_audit_retention_days: 30,
  audit_retention_locked: false, gateway_audit_retention_locked: false,
}

async function retentionFixture(
  context: BrowserContext,
  initial: Partial<typeof capacity & typeof retention> = { ...capacity, ...retention },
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
        const requiresVersion = 'audit_retention_days' in update || 'gateway_audit_retention_days' in update
        if ((requiresVersion || 'version' in update) && update.version !== settings.version) {
          return json({ error: 'Settings version changed' }, 409)
        }
        const currentVersion = settings.version
        settings = { ...settings, ...update }
        if (currentVersion !== undefined) settings.version = currentVersion + 1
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

for (const { maxCpu, expectedCpu } of [{ maxCpu: 12, expectedCpu: '24' }, { maxCpu: 16, expectedCpu: '16' }]) {
  test(`an audit retention conflict refreshes both forms when saved CPU is ${maxCpu}`, async ({ context, page }) => {
    const { updates, replaceSettings, failReads } = await retentionFixture(context)
    await page.goto('/settings')
    const { general, gateway, save, dialog } = controls(page)
    const cpu = page.getByLabel('Maximum CPU cores')
    await expect(general).toHaveValue('180')
    await cpu.fill('24')
    await general.fill('60')
    await save.click()
    await expect(dialog).toBeVisible()
    replaceSettings({ version: 8, max_cpu: maxCpu, audit_retention_days: 120, gateway_audit_retention_days: 45 })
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
    await expect(cpu).toHaveValue(expectedCpu)
    await expect(save).toBeDisabled()
    await general.fill('60')
    await save.click()
    await expect(dialog).toContainText(/120.*60 days/)
    await dialog.getByRole('button', { name: 'Shorten and save' }).click()
    await expect(page.getByRole('status')).toContainText('Audit retention saved')
    expect(updates[1]).toEqual({ version: 8, audit_retention_days: 60 })
  })
}

test('a capacity conflict discards the stale draft and requires a fresh edit after retry', async ({ context, page }) => {
  const { updates, replaceSettings, failReads } = await retentionFixture(context)
  await page.goto('/settings')
  const cpu = page.getByLabel('Maximum CPU cores')
  const memory = page.getByLabel('Maximum memory (MB)')
  const saveCapacity = page.getByRole('button', { name: 'Save changes', exact: true })
  const saved = page.getByRole('status').filter({ hasText: 'Settings saved.' })
  const { general, save: saveRetention } = controls(page)

  await memory.fill('16384')

  // Another administrator changed retention, leaving all capacity values intact.
  replaceSettings({ version: 8, audit_retention_days: 120 })
  failReads(true)
  const staleSave = page.waitForResponse((response) =>
    response.url().endsWith('/api/v1/settings') && response.request().method() === 'PUT')
  await saveCapacity.click()
  expect((await staleSave).status()).toBe(409)
  await expect(page.getByRole('status').filter({ hasText: /capacity edits were discarded/i })).toBeVisible()
  const retry = page.getByRole('alert').filter({ hasText: 'Settings unavailable' }).getByRole('button', { name: 'Retry' })
  await expect(retry).toBeVisible()
  await expect(saveCapacity).toBeHidden()
  await expect(saveRetention).toBeHidden()
  expect(updates).toHaveLength(1)
  expect(updates[0]).toMatchObject({ version: 7, max_cpu: 12, max_memory_mb: 16384 })

  // A retry can pause offline, then encounter another failure after reconnecting.
  await context.setOffline(true)
  await expect.poll(() => page.evaluate(() => navigator.onLine)).toBe(false)
  await retry.click()
  await expect(retry).toHaveCount(0)
  await context.setOffline(false)
  await expect(retry).toBeVisible({ timeout: 15_000 })
  await expect(saveCapacity).toBeHidden()
  await expect(saveRetention).toBeHidden()

  failReads(false)
  await retry.click()
  await expect(cpu).toHaveValue('12')
  await expect(memory).toHaveValue('8192')
  await expect(general).toHaveValue('120')
  await expect(saveCapacity).toBeDisabled()
  expect(updates).toHaveLength(1)

  await memory.fill('16384')
  await saveCapacity.click()
  await expect(saved).toBeVisible()
  expect(updates).toHaveLength(2)
  expect(updates[1]).toMatchObject({ version: 8, max_cpu: 12, max_memory_mb: 16384 })
})

test('a failed conflict refresh keeps stale settings unavailable after navigating away', async ({ context, page }) => {
  const { updates, replaceSettings, failReads } = await retentionFixture(context)
  await page.goto('/settings')
  const cpu = page.getByLabel('Maximum CPU cores')
  const saveCapacity = page.getByRole('button', { name: 'Save changes', exact: true })
  const retry = page.getByRole('alert').filter({ hasText: 'Settings unavailable' }).getByRole('button', { name: 'Retry' })
  const { general, save: saveRetention } = controls(page)
  await cpu.fill('24')
  replaceSettings({ version: 8, max_cpu: 16, audit_retention_days: 120 })
  failReads(true)
  await saveCapacity.click()
  await expect(retry).toBeVisible()

  await page.getByRole('link', { name: 'Overview', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Settings', exact: true })).toBeHidden()
  await page.getByRole('link', { name: 'Settings', exact: true }).click()
  await expect(retry).toBeVisible()
  await expect(saveCapacity).toBeHidden()
  await expect(saveRetention).toBeHidden()

  failReads(false)
  await retry.click()
  await expect(cpu).toHaveValue('16')
  await expect(general).toHaveValue('120')
  expect(updates).toHaveLength(1)
})

test('capacity settings use an available version without audit retention fields', async ({ context, page }) => {
  const { updates } = await retentionFixture(context, { ...capacity, version: 7 })
  await page.goto('/settings')
  const cpu = page.getByLabel('Maximum CPU cores')
  const saved = page.getByRole('status').filter({ hasText: 'Settings saved.' })
  await expect(page.getByRole('heading', { name: 'Audit retention', exact: true })).toHaveCount(0)
  await cpu.fill('24')
  await page.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(saved).toBeVisible()
  expect(updates[0]).toMatchObject({ version: 7, max_cpu: 24 })
  await cpu.fill('25')
  await expect(saved).toHaveCount(0)
})

test('configured capacity limits cannot be cleared in a save', async ({ context, page }) => {
  const { updates } = await retentionFixture(context, { ...capacity, user_disk_mb: undefined })
  await page.goto('/settings')
  const cpu = page.getByLabel('Maximum CPU cores')
  const userDisk = page.getByLabel('Allocated disk per user (MB)')
  const save = page.getByRole('button', { name: 'Save changes', exact: true })
  await expect(cpu).toHaveValue('12')
  await expect(userDisk).toHaveValue('')

  await cpu.fill('')
  await save.click()
  expect(await cpu.evaluate((field: HTMLInputElement) => field.validity.valueMissing)).toBe(true)
  expect(updates).toHaveLength(0)

  await cpu.fill('012')
  await expect(save).toBeDisabled()

  await cpu.fill('24')
  await save.click()
  await expect(page.getByRole('status')).toContainText('Settings saved.')
  expect(updates).toHaveLength(1)
  expect(updates[0]).not.toHaveProperty('user_disk_mb')
})

test('capacity settings still save without a version on an older server', async ({ context, page }) => {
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
