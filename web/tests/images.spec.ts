import { expect, test, type BrowserContext } from '@playwright/test'

const alpine = 'registry.example.test/base/alpine:latest'
const busybox = 'registry.example.test/base/busybox:latest'
const debian = 'registry.example.test/base/debian:latest'
const byDigest = 'registry.example.test/base/debian@sha256:' + 'a'.repeat(64)

function image(reference: string, templates: string[] = [], sandboxes: string[] = []) {
  return { reference, digest: 'sha256:' + 'a'.repeat(64), size: 1024, architecture: 'arm64', templates, sandboxes }
}

async function imageFixture(
  context: BrowserContext,
  initial: ReturnType<typeof image>[],
  admin = true,
) {
  let inventory = initial
  let readError = false
  type MutationRequest = { method: string; path: string; reference?: string }
  const mutations: MutationRequest[] = []
  let mutate = async (_request: MutationRequest): Promise<{ body: unknown; status?: number }> => ({ body: {} })
  let beforeRead: (() => Promise<void>) | undefined
  const csrf = 'image-test-session'
  await context.route('**/api/v1/**', async (route) => {
    const request = route.request()
    const { pathname, searchParams } = new URL(request.url())
    const json = (body: unknown, status = 200) => route.fulfill({ json: body, status })
    switch (pathname) {
      case '/api/v1/status': return json({ mode: 'server' })
      case '/api/v1/me': return json({ id: 'alice', username: 'alice', admin, csrf, groups: [] })
      case '/api/v1/images':
      case '/api/v1/images/prune': {
        expect(request.headers()['x-csrf-token']).toBe(csrf)
        const method = request.method()
        if (method === 'GET') {
          await beforeRead?.()
          return readError ? json({ error: 'image inventory unavailable' }, 503) : json(inventory)
        }
        const reference = method === 'POST'
          ? request.postDataJSON()?.reference
          : searchParams.get('reference') ?? undefined
        const operation = { method, path: pathname, reference }
        mutations.push(operation)
        const { body, status } = await mutate(operation)
        return json(body, status)
      }
      default: return json([])
    }
  })
  return {
    mutations,
    setInventory: (value: typeof inventory) => { inventory = value },
    failReads: (value: boolean) => { readError = value },
    onMutation: (handler: typeof mutate) => { mutate = handler },
    beforeRead: (handler: typeof beforeRead) => { beforeRead = handler },
  }
}

test('pull reports the normalized reference and remove confirms the encoded selector', async ({ context, page }) => {
  const fixture = await imageFixture(context, [image(byDigest)])
  fixture.onMutation(async ({ method }) => {
    if (method === 'POST') {
      fixture.setInventory([image(byDigest), image(alpine)])
      return { body: { reference: alpine } }
    }
    fixture.setInventory([image(alpine)])
    return { body: {} }
  })
  await page.goto('/images')
  await page.getByRole('button', { name: 'Pull image' }).click()
  const pull = page.getByRole('dialog', { name: 'Pull image' })
  await pull.getByLabel('Image reference').fill('registry.example.test/base/alpine')
  await pull.getByRole('button', { name: 'Pull image' }).click()
  await expect(page.getByRole('status')).toContainText('Pulled ' + alpine + '.')
  await expect(page.getByRole('row', { name: new RegExp(alpine) })).toBeVisible()

  const remove = page.getByRole('button', { name: 'Remove ' + byDigest })
  await remove.click()
  const confirmation = page.getByRole('dialog', { name: 'Remove image' })
  await expect(confirmation).toContainText(byDigest)
  expect(fixture.mutations).toHaveLength(1)
  await confirmation.getByRole('button', { name: 'Close dialog' }).click()
  await expect(confirmation).toHaveCount(0)
  expect(fixture.mutations).toHaveLength(1)
  await remove.click()
  const deletion = page.waitForRequest((request) => request.method() === 'DELETE' && request.url().includes('/api/v1/images?'))
  await confirmation.getByRole('button', { name: 'Remove image' }).click()
  expect(new URL((await deletion).url()).search).toBe('?reference=' + encodeURIComponent(byDigest))
  await expect(page.getByRole('status')).toContainText('Removed ' + byDigest + '.')
  await expect(remove).toHaveCount(0)
  expect(fixture.mutations).toEqual([
    { method: 'POST', path: '/api/v1/images', reference: 'registry.example.test/base/alpine' },
    { method: 'DELETE', path: '/api/v1/images', reference: byDigest },
  ])
})

test('prune confirms the action and reports plural, singular, and zero counts', async ({ context, page }) => {
  const fixture = await imageFixture(context, [image(alpine), image(busybox), image(debian)])
  const remaining = [[image(debian)], [], []]
  fixture.onMutation(async () => {
    const attempt = fixture.mutations.length - 1
    fixture.setInventory(remaining[attempt])
    return { body: [[alpine, busybox], [debian], []][attempt] }
  })
  await page.goto('/images')
  for (const [attempt, notice] of ['Pruned 2 images.', 'Pruned 1 image.', 'Pruned 0 images.'].entries()) {
    await page.getByRole('button', { name: 'Prune cache' }).click()
    const confirmation = page.getByRole('dialog', { name: 'Prune unused images' })
    await expect(confirmation).toContainText('without a sandbox or template reference')
    expect(fixture.mutations).toHaveLength(attempt)
    await confirmation.getByRole('button', { name: 'Prune unused images' }).click()
    await expect(page.getByRole('status')).toContainText(notice)
  }
  expect(fixture.mutations).toEqual(Array(3).fill({ method: 'POST', path: '/api/v1/images/prune' }))
  await expect(page.getByText('No images cached')).toBeVisible()
})

for (const admin of [true, false]) {
  test(`image associations and actions respect ${admin ? 'administrator' : 'member'} access`, async ({ context, page }) => {
    const fixture = await imageFixture(context, [image(alpine, ['private-template']), image(busybox, [], ['private-sandbox']), image(debian)], admin)
    await page.goto('/images')
    await expect(page.getByRole('table', { name: 'Image cache' })).toBeVisible()
    const removeTemplate = page.getByRole('button', { name: 'Remove ' + alpine })
    const removeSandbox = page.getByRole('button', { name: 'Remove ' + busybox })
    if (admin) {
      await expect(page.getByText('Templates: private-template')).toBeVisible()
      await expect(page.getByText('Sandboxes: private-sandbox')).toBeVisible()
      await expect(removeTemplate).toBeDisabled()
      await expect(removeSandbox).toBeDisabled()
      await expect(page.getByRole('button', { name: 'Remove ' + debian })).toBeEnabled()
    } else {
      await expect(page.getByText(/private-template|private-sandbox/)).toHaveCount(0)
      await expect(page.getByRole('columnheader', { name: 'Used by' })).toHaveCount(0)
      await expect(page.getByRole('button', { name: /Remove |Prune cache|Pull image/ })).toHaveCount(0)
    }
    expect(fixture.mutations).toEqual([])
  })
}

for (const [status, error, notice] of [
  [409, 'image referenced', 'This image is now in use.'],
  [404, 'image not found', 'This image is no longer cached.'],
] as const) {
  test(`a remove returning ${status} refreshes the stale selection`, async ({ context, page }) => {
    const fixture = await imageFixture(context, [image(alpine)])
    fixture.onMutation(async () => {
      fixture.setInventory(status === 409 ? [image(alpine, ['new-template'])] : [])
      return { body: { error }, status }
    })
    await page.goto('/images')
    const remove = page.getByRole('button', { name: 'Remove ' + alpine })
    await remove.click()
    const confirmation = page.getByRole('dialog', { name: 'Remove image' })
    await confirmation.getByRole('button', { name: 'Remove image' }).click()
    await expect(confirmation).toHaveCount(0)
    await expect(page.getByRole('alert')).toContainText(notice)
    if (status === 409) {
      await expect(page.getByText('Templates: new-template')).toBeVisible()
      await expect(remove).toBeDisabled()
    } else {
      await expect(page.getByText('No images cached')).toBeVisible()
      await expect(remove).toHaveCount(0)
    }
    expect(fixture.mutations).toHaveLength(1)
  })
}

test('a failed prune refreshes partial changes and can recover from a failed inventory read', async ({ context, page }) => {
  const fixture = await imageFixture(context, [image(alpine), image(busybox)])
  fixture.onMutation(async () => {
    fixture.setInventory([image(busybox)])
    fixture.failReads(true)
    return { body: { error: 'image cache unavailable' }, status: 503 }
  })
  await page.goto('/images')
  const prune = page.getByRole('button', { name: 'Prune cache' })
  await prune.click()
  await page.getByRole('dialog').getByRole('button', { name: 'Prune unused images' }).click()
  await expect(page.getByRole('alert').filter({ hasText: 'image cache unavailable' })).toBeVisible()
  const retry = page.getByRole('alert').filter({ hasText: 'image inventory unavailable' }).getByRole('button', { name: 'Retry' })
  await expect(retry).toBeVisible()
  await expect(prune).toBeDisabled()
  await expect(page.getByRole('button', { name: 'Remove ' + alpine })).toBeDisabled()
  await expect(page.getByRole('status').filter({ hasText: /Pruned/ })).toHaveCount(0)
  expect(fixture.mutations).toHaveLength(1)

  fixture.failReads(false)
  await retry.click()
  await expect(page.getByRole('button', { name: 'Remove ' + alpine })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Remove ' + busybox })).toBeEnabled()
  await expect(prune).toBeEnabled()
  expect(fixture.mutations).toHaveLength(1)
})

test('a completed prune reports its result while the inventory refresh is pending', async ({ context, page }) => {
  const fixture = await imageFixture(context, [image(alpine)])
  const refresh = Promise.withResolvers<void>()
  fixture.onMutation(async () => {
    fixture.setInventory([])
    fixture.beforeRead(() => refresh.promise)
    return { body: [alpine] }
  })
  await page.goto('/images')
  const prune = page.getByRole('button', { name: 'Prune cache' })
  await prune.click()
  await page.getByRole('dialog').getByRole('button', { name: 'Prune unused images' }).click()
  await expect(page.getByRole('status')).toContainText('Pruned 1 image.')
  await expect(prune).toBeDisabled()
  await expect(page.getByRole('button', { name: 'Remove ' + alpine })).toBeDisabled()
  refresh.resolve()
  await expect(page.getByText('No images cached')).toBeVisible()
  await expect(prune).toBeEnabled()
})

test('a pending operation blocks repeat confirmation, dismissal and overlap after navigating away', async ({ context, page }) => {
  const fixture = await imageFixture(context, [image(alpine)])
  const operation = Promise.withResolvers<void>()
  fixture.onMutation(async () => {
    await operation.promise
    fixture.setInventory([])
    return { body: [alpine] }
  })
  await page.goto('/')
  await page.getByRole('link', { name: 'Images', exact: true }).click()
  const prune = page.getByRole('button', { name: 'Prune cache' })
  await prune.click()
  const confirmation = page.getByRole('dialog', { name: 'Prune unused images' })
  const confirm = confirmation.getByRole('button', { name: 'Prune unused images' })
  await confirm.dblclick()
  await expect(confirm).toBeDisabled()
  await page.keyboard.press('Escape')
  await expect(confirmation).toBeVisible()
  expect(fixture.mutations).toHaveLength(1)

  await page.goBack()
  await page.getByRole('link', { name: 'Images', exact: true }).click()
  await expect(prune).toBeDisabled()
  await expect(page.getByRole('button', { name: 'Pull image' })).toBeDisabled()
  operation.resolve()
  await expect(page.getByRole('status').filter({ hasText: 'Pruned 1 image.' })).toBeVisible()
  await expect(page.getByText('No images cached')).toBeVisible()
  await page.getByRole('button', { name: 'Pull image' }).click()
  await expect(page.getByRole('dialog', { name: 'Pull image' })).toBeVisible()
  expect(fixture.mutations).toHaveLength(1)
})

test('confirming prune offline requires a new confirmation after reconnecting', async ({ context, page }) => {
  const fixture = await imageFixture(context, [image(alpine)])
  fixture.onMutation(async () => ({ body: [] }))
  await page.goto('/images')
  const prune = page.getByRole('button', { name: 'Prune cache' })
  await prune.click()
  const confirmation = page.getByRole('dialog', { name: 'Prune unused images' })
  await context.setOffline(true)
  await expect.poll(() => page.evaluate(() => navigator.onLine)).toBe(false)
  await confirmation.getByRole('button', { name: 'Prune unused images' }).click()
  await expect(confirmation).toHaveCount(0)
  await expect(page.getByRole('alert')).toContainText('Reconnect and confirm the image operation again.')
  expect(fixture.mutations).toEqual([])

  await context.setOffline(false)
  await expect.poll(() => page.evaluate(() => navigator.onLine)).toBe(true)
  await prune.click()
  await expect(confirmation).toBeVisible()
  expect(fixture.mutations).toEqual([])
  await confirmation.getByRole('button', { name: 'Prune unused images' }).click()
  await expect(page.getByRole('status')).toContainText('Pruned 0 images.')
  expect(fixture.mutations).toHaveLength(1)
})

test('opening Images refreshes a recent empty overview after a sandbox caches an image', async ({ context, page }) => {
  const fixture = await imageFixture(context, [])
  // Keep the overview snapshot inside the normal freshness window even on slow runners.
  await page.clock.setFixedTime(new Date('2026-01-01T10:00:00Z'))
  await page.goto('/')
  await expect(page.getByText('0 B on host disk', { exact: true })).toBeVisible()
  fixture.setInventory([image(alpine, ['Workspace template'], ['Stopped sandbox'])])
  await page.getByRole('link', { name: 'View image cache' }).click()
  const row = page.getByRole('table', { name: 'Image cache' }).getByRole('row').filter({ hasText: alpine })
  await expect(row).toContainText('Stopped sandbox')
  await expect(row.getByRole('button', { name: 'Remove ' + alpine })).toBeDisabled()
})
