import AxeBuilder from '@axe-core/playwright'
import { expect, test, type BrowserContext, type Request } from '@playwright/test'

const alice = { id: 'alice', username: 'alice', admin: false }
const administrator = { id: 'admin', username: 'administrator', admin: true }
const overview = {
  runtime: 'demo', inventory_trusted: true, gateway: true, running: 1, reserved_cpu: 5, reserved_memory_mb: 3072,
  cpu_percent: 9, memory_used_mb: 1024, memory_total_mb: 8192, cpu_total: 12,
  refusals: [{ username: 'alice', reason: 'Quota reached', time: '2026-03-19T10:20:00Z' }],
}
const ownSandbox = {
  id: 'workspace', name: 'my-workspace', owner: 'alice', username: 'alice', state: 'stopped',
  template: 'Development', template_id: 'template', image: 'registry.example/dev:1', model: '',
  policy_version: 1, cpu: 2, memory_mb: 1024, outdated: false, external: false, rules: [],
  default: 'deny', provider_block_count: 1,
  last_admin_access: { by: 'support-operator', time: 1773915600, action: 'terminal.open' },
}

async function isolateApi(
  context: BrowserContext,
  role = alice,
  mode: 'local' | 'server' = 'server',
  secondInstance?: { overview: typeof overview; sandbox: typeof ownSandbox },
) {
  const active = new Set<number>(role.admin && mode === 'server' ? [4173] : [])
  let sandbox = { ...ownSandbox }
  await context.route('**/api/v1/**', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    const port = Number(url.port)
    const endpoint = url.pathname.replace('/api/v1', '')
    const method = request.method()
    const json = (body: unknown, status = 200) => route.fulfill({ json: body, status })
    const second = port === 4174 ? secondInstance : undefined
    const csrf = second ? 'session-for-second-origin' : 'session-local-to-origin'

    if (second) {
      expect(request.headers().authorization).toBeUndefined()
      expect(request.headers()['x-csrf-token']).not.toBe('session-local-to-origin')
    }

    if (endpoint === '/status') return json({ mode })
    if (endpoint === '/login' || endpoint === '/local/session') {
      expect(method).toBe('POST')
      expect(request.postDataJSON()).toEqual(endpoint === '/login'
        ? { username: 'alice', password: 'test-password' }
        : { token: 'local-test-token' })
      active.add(port)
      return json({ user: role, csrf })
    }
    if (!active.has(port)) return json({ error: 'Sign in required' }, 401)
    if (endpoint === '/me') return json({ ...role, csrf, groups: [] })
    expect(request.headers()['x-csrf-token']).toBe(csrf)

    switch (endpoint) {
      case '/overview': return json(second?.overview ?? overview)
      case '/sandboxes': return json([second?.sandbox ?? sandbox])
      case '/sandboxes/workspace': return json(sandbox)
      case '/sandboxes/workspace/start':
        sandbox = { ...sandbox, state: 'running' }
        return json(sandbox)
      case '/images':
        return json([{
          reference: 'registry.example/dev:1', digest: 'sha256:0123', architecture: 'amd64', size: 1024,
          sandboxes: ['my-workspace', 'another-users-private-sandbox'], templates: ['private-template-association'],
        }])
      case '/gateway': return json({ healthy: true, requests: 12, errors: 0, sessions: [] })
      case '/settings': return json({ max_cpu: 12, max_memory_mb: 8192, max_sandboxes: 10, max_per_user: 4 })
      default: return json([])
    }
  })
}

test('regular users can sign in, start a sandbox, and attach its terminal', async ({ context, page }) => {
  await isolateApi(context)
  let sessionOpened = false
  let resize: string | Buffer | undefined
  await page.routeWebSocket('**/api/v1/sandboxes/workspace/terminal', (socket) => {
    sessionOpened = true
    socket.onMessage((data) => { resize = data })
    socket.send('Terminal ready\r\n')
  })
  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([])
  await page.getByLabel('Username').fill('alice')
  await page.getByLabel('Password').fill('test-password')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible()
  await expect(page.getByRole('meter', { name: 'Processor actual use' })).toHaveAttribute('aria-valuetext', '9%')
  await expect(page.getByRole('meter', { name: 'Processor reserved' })).toHaveAttribute('aria-valuetext', '5 / 12 vCPU')
  await expect(page.getByRole('link', { name: 'Users', exact: true })).toHaveCount(0)
  await expect(page.getByRole('link', { name: 'Audit', exact: true })).toHaveCount(0)
  await page.getByRole('button', { name: 'Personal API tokens' }).click()
  await expect(page.getByRole('dialog', { name: 'Personal API tokens' })).toBeVisible()
  await page.getByRole('button', { name: 'Close dialog' }).click()
  await page.getByRole('link', { name: 'Images', exact: true }).click()
  await expect(page.getByText('registry.example/dev:1')).toBeVisible()
  await expect(page.getByText('another-users-private-sandbox')).toHaveCount(0)
  await expect(page.getByText('private-template-association')).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Pull image' })).toHaveCount(0)
  await page.getByRole('link', { name: 'Sandboxes', exact: true }).click()
  await page.getByRole('link', { name: 'my-workspace' }).click()
  await expect(page.getByText('Last administrator access')).toBeVisible()
  await page.getByRole('button', { name: 'Usage', exact: true }).click()
  await expect(page.getByText('0 vCPU', { exact: true })).toBeVisible()
  await expect(page.getByText('0 MB', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Policy', exact: true }).click()
  await expect(page.getByText('Default: deny')).toBeVisible()
  await expect(page.getByText('Configured provider destinations are blocked.')).toBeVisible()
  await page.getByRole('button', { name: 'Start sandbox' }).click()
  await expect(page.getByRole('button', { name: 'Stop sandbox' })).toBeVisible()
  await page.getByRole('button', { name: 'Terminal', exact: true }).click()
  await expect.poll(() => sessionOpened).toBe(true)
  await expect.poll(() => resize ? JSON.parse(String(resize)).cols : 0).toBeGreaterThan(0)
})

const launchId = '20dfd678-52ee-4fe9-81c7-948cd0e89d15'
const startingSandbox = { ...ownSandbox, state: 'starting', launch_id: launchId }

test('an owner can cancel a launch while Start is pending', async ({ context, page }) => {
  await isolateApi(context)
  let state = 'stopped'
  let releaseStart!: () => void
  const heldStart = new Promise<void>((resolve) => { releaseStart = resolve })
  await page.route('**/api/v1/sandboxes/workspace', (route) => route.fulfill({ json: {
    ...ownSandbox, state, launch_id: state === 'starting' ? launchId : undefined,
  } }))
  await page.route('**/api/v1/sandboxes/workspace/start', async (route) => {
    state = 'starting'
    await heldStart
    state = 'stopped'
    await route.fulfill({ status: 409, json: { error: 'Launch cancelled' } })
  })
  await page.route('**/api/v1/sandboxes/workspace/cancel', (route) => {
    expect(route.request().method()).toBe('POST')
    expect(route.request().postDataJSON()).toEqual({ launch_id: launchId })
    state = 'stopping'
    return route.fulfill({ json: { cancel_requested: true } })
  })

  await page.clock.install()
  await page.goto('/sandboxes/workspace')
  await page.getByLabel('Username').fill('alice')
  await page.getByLabel('Password').fill('test-password')
  await page.getByRole('button', { name: 'Sign in' }).click()
  try {
    await page.getByRole('button', { name: 'Start sandbox' }).click()
    await expect.poll(() => state).toBe('starting')
    await page.clock.fastForward(5100)
    await expect(page.getByText('starting', { exact: true })).toBeVisible()
    await page.getByRole('button', { name: 'Cancel launch' }).click()
    await expect(page.getByText('stopping', { exact: true })).toBeVisible()
    await expect(page.getByRole('status')).toContainText(/cleanup.*in progress/i)
    await expect(page.getByRole('button', { name: 'Cancel launch' })).toHaveCount(0)
    const startResponse = page.waitForResponse('**/api/v1/sandboxes/workspace/start')
    releaseStart()
    await startResponse
  } finally {
    releaseStart()
  }
  await page.clock.fastForward(5100)
  await expect(page.getByText('stopped', { exact: true })).toBeVisible()
  await expect(page.getByRole('status').filter({ hasText: /cleanup/i })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Start sandbox' })).toBeEnabled()
  await expect(page.getByRole('alert')).toHaveCount(0)
})

test('a cancelled create that disappears clears the cached sandbox detail', async ({ context, page }) => {
  await isolateApi(context, administrator)
  let removed = false
  await page.route('**/api/v1/sandboxes', (route) => route.fulfill({ json: removed ? [] : [startingSandbox] }))
  await page.route('**/api/v1/sandboxes/workspace', (route) => removed
    ? route.fulfill({ status: 404, json: { error: 'Not found' } })
    : route.fulfill({ json: startingSandbox }))
  await page.route('**/api/v1/sandboxes/workspace/cancel', (route) => {
    removed = true
    return route.fulfill({ json: { cancel_requested: true } })
  })

  await page.goto('/sandboxes/workspace')
  const heading = page.getByRole('heading', { name: 'my-workspace' })
  const cancel = page.getByRole('button', { name: 'Cancel launch' })
  await expect(heading).toBeVisible()
  await cancel.click()
  await expect(page.getByText('Sandbox unavailable')).toBeVisible()
  await expect(heading).toHaveCount(0)
  await expect(cancel).toHaveCount(0)
  await expect(page.getByText(/cleanup is in progress/i)).toHaveCount(0)
  await page.getByRole('main').getByRole('link', { name: 'Sandboxes', exact: true }).click()
  await expect(page.getByText('No sandboxes found')).toBeVisible()
})

test('a stale cancel reports the conflict and leaves the replacement launch alone', async ({ context, page }) => {
  await isolateApi(context, administrator)
  let current = startingSandbox
  const mutations: Request[] = []
  await page.route('**/api/v1/sandboxes**', (route) => {
    const request = route.request()
    const { pathname } = new URL(request.url())
    if (request.method() !== 'GET') {
      mutations.push(request)
      current = { ...current, launch_id: 'faee0655-25a4-4af4-89cb-c382d9706cd4', image: 'registry.example/dev:2' }
      return route.fulfill({ status: 409, json: { error: 'Launch attempt has changed' } })
    }
    if (pathname === '/api/v1/sandboxes/workspace') return route.fulfill({ json: current })
    if (pathname === '/api/v1/sandboxes') return route.fulfill({ json: [current] })
    return route.fallback()
  })

  await page.clock.setFixedTime(new Date())
  await Promise.all([page.waitForResponse('**/api/v1/overview'), page.goto('/sandboxes')])
  const row = page.getByRole('row', { name: /my-workspace starting/ })
  await expect(row).toContainText('registry.example/dev:1')
  await row.getByRole('link', { name: 'my-workspace' }).click()
  await expect(page.getByText('starting', { exact: true })).toBeVisible()
  const cancel = page.getByRole('button', { name: 'Cancel launch' })
  const viewedCancel = await cancel.elementHandle()
  const [detail] = await Promise.all([
    page.waitForResponse((response) =>
      response.url().endsWith('/api/v1/sandboxes/workspace') && response.request().method() === 'GET'),
    page.waitForResponse('**/api/v1/overview'),
    cancel.click(),
  ])
  expect((await detail.json()).launch_id).toBe('faee0655-25a4-4af4-89cb-c382d9706cd4')
  await expect(page.getByRole('alert')).toHaveText('Launch attempt has changed')
  await expect(cancel).toBeEnabled()
  expect(await viewedCancel.evaluate((button) => button.isConnected)).toBe(false)
  await page.getByRole('main').getByRole('link', { name: 'Sandboxes', exact: true }).click()
  await expect(row).toContainText('registry.example/dev:2')
  expect(mutations.map((request) => [request.method(), new URL(request.url()).pathname, request.postDataJSON()])).toEqual([
    ['POST', '/api/v1/sandboxes/workspace/cancel', { launch_id: launchId }],
  ])
})

test('cancel is only offered on a visible managed starting sandbox with an attempt ID', async ({ context, page }) => {
  await isolateApi(context)
  const variants = {
    workspace: startingSandbox,
    external: { ...startingSandbox, id: 'external', external: true },
    legacy: { ...startingSandbox, id: 'legacy', launch_id: undefined },
    running: { ...startingSandbox, id: 'running', state: 'running' },
    'other-owner': { ...startingSandbox, id: 'other-owner', owner: 'bob' },
    private: { ...startingSandbox, id: 'private', owner: 'bob', username: 'bob' },
  }
  for (const sandbox of Object.values(variants)) {
    await page.route(`**/api/v1/sandboxes/${sandbox.id}`, (route) => route.fulfill({ json: sandbox }))
  }

  await page.goto('/sandboxes/workspace')
  await page.getByLabel('Username').fill('alice')
  await page.getByLabel('Password').fill('test-password')
  await page.getByRole('button', { name: 'Sign in' }).click()
  const cancel = page.getByRole('button', { name: 'Cancel launch' })
  await expect(cancel).toBeVisible()
  for (const id of ['external', 'legacy', 'running', 'other-owner']) {
    await page.goto('/sandboxes/' + id)
    await expect(page.getByRole('heading', { name: 'my-workspace' })).toBeVisible()
    await expect(cancel).toHaveCount(0)
  }
  await page.goto('/sandboxes/private')
  await expect(page.getByText('Sandbox unavailable')).toBeVisible()
  await expect(cancel).toHaveCount(0)
})

test('a pending create can be inspected for cancellation and settling it preserves navigation', async ({ context, page }) => {
  await isolateApi(context, administrator)
  let created: typeof startingSandbox | undefined
  let releaseCreate!: () => void
  const heldCreate = new Promise<void>((resolve) => { releaseCreate = resolve })
  await page.route('**/api/v1/templates', (route) => route.fulfill({ json: [{
    id: 'template', name: 'Development', version: 1, image: ownSandbox.image, cpu: 2, memory_mb: 1024,
    policy_id: 'policy', secret_ids: [], models: [], users: [], groups: [], public: true, env: {},
  }] }))
  await page.route('**/api/v1/sandboxes/launching', (route) => route.fulfill({ json: created }))
  await page.route('**/api/v1/sandboxes', async (route) => {
    if (route.request().method() === 'GET') return route.fulfill({ json: created ? [created] : [] })
    created = { ...startingSandbox, id: 'launching', name: 'new-workspace' }
    await heldCreate
    created = { ...created, state: 'running' }
    return route.fulfill({ json: created })
  })

  await page.goto('/sandboxes')
  await page.getByRole('button', { name: 'New sandbox' }).click()
  const form = page.getByRole('dialog', { name: 'Create sandbox' })
  await form.getByLabel('Sandbox name').fill('new-workspace')
  await form.getByLabel('Template', { exact: true }).selectOption('template')
  await form.getByRole('button', { name: 'Create sandbox' }).click()
  try {
    await expect(form.getByRole('status')).toContainText(/cancel/i)
    await expect.poll(() => created?.state).toBe('starting')
    await form.getByRole('button', { name: 'View sandbox inventory' }).click()
    await page.getByRole('link', { name: 'new-workspace' }).click()
    await expect(page.getByRole('button', { name: 'Cancel launch' })).toBeVisible()
    await page.getByRole('main').getByRole('link', { name: 'Sandboxes', exact: true }).click()
    await expect(page.getByRole('row', { name: /new-workspace starting/ })).toBeVisible()
  } finally {
    releaseCreate()
  }
  await expect(page.getByRole('row', { name: /new-workspace running/ })).toBeVisible()
  await expect(page).toHaveURL(/\/sandboxes$/)
})

test('sandbox logs show only the selected sandbox’s server refusals', async ({ context, page }) => {
  await isolateApi(context, administrator)
  const secondSandbox = { ...ownSandbox, id: 'second', name: 'second-workspace' }
  await page.route('**/api/v1/sandboxes', (route) => route.fulfill({ json: [ownSandbox, secondSandbox] }))
  await page.route('**/api/v1/sandboxes/second', (route) => route.fulfill({ json: secondSandbox }))
  const guestText = '<strong>gateway.refuse: message printed by the guest</strong>'
  await page.route('**/api/v1/sandboxes/workspace/logs', (route) =>
    route.fulfill({ contentType: 'text/plain', body: guestText }))
  let releaseRefusals!: () => void
  const heldRefusals = new Promise<void>((resolve) => { releaseRefusals = resolve })
  await page.route('**/api/v1/sandboxes/workspace/gateway-refusals', async (route) => {
    await heldRefusals
    await route.fulfill({ json: [
      { time: 1773915602, reason: 'model allowance exhausted' },
      { time: 1773915602, reason: 'invalid gateway request' },
      { time: 1773915600, reason: 'gateway access denied' },
    ] })
  })
  await page.route('**/api/v1/sandboxes/second/logs', (route) =>
    route.fulfill({ contentType: 'text/plain', body: '' }))
  await page.route('**/api/v1/sandboxes/second/gateway-refusals', (route) => route.fulfill({ json: [] }))

  try {
    await page.goto('/sandboxes/workspace')
    await page.getByRole('button', { name: 'Logs', exact: true }).click()
    await expect(page.getByText(guestText, { exact: true })).toBeVisible()
    await expect(page.getByRole('status').filter({ hasText: 'Loading gateway refusals' })).toBeVisible()
  } finally {
    releaseRefusals()
  }
  const refusals = page.getByRole('table', { name: 'Gateway refusals' })
  await expect(refusals.getByRole('cell').and(refusals.getByText(/gateway|allowance/))).toHaveText([
    'model allowance exhausted', 'invalid gateway request', 'gateway access denied',
  ], { timeout: 5000 })
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([])

  await page.getByRole('main').getByRole('link', { name: 'Sandboxes', exact: true }).click()
  await page.getByRole('link', { name: 'second-workspace' }).click()
  await page.getByRole('button', { name: 'Logs', exact: true }).click()
  await expect(page.getByText('No gateway refusals', { exact: true })).toBeVisible()
  await expect(page.getByText('No log output', { exact: true })).toBeVisible()
  await expect(page.getByText('model allowance exhausted', { exact: true })).toHaveCount(0)
})

test('sandbox logs report runtime and gateway errors independently', async ({ context, page }) => {
  await isolateApi(context, administrator)
  let runtimeFails = true
  let gatewayFails = false
  await page.route('**/api/v1/sandboxes/workspace/logs', (route) => runtimeFails
    ? route.fulfill({ status: 409, json: { error: 'Runtime logs unavailable' } })
    : route.fulfill({ contentType: 'text/plain', body: 'Runtime output recovered' }))
  await page.route('**/api/v1/sandboxes/workspace/gateway-refusals', (route) => gatewayFails
    ? route.fulfill({ status: 403, json: { error: 'Refusal history unavailable' } })
    : route.fulfill({ json: [{ time: 1773915600, reason: 'invalid gateway request' }] }))

  await page.clock.install()
  await page.goto('/sandboxes/workspace')
  await page.getByRole('button', { name: 'Logs', exact: true }).click()
  const alert = page.getByRole('alert')
  await expect(alert).toContainText('Runtime logs unavailable', { timeout: 5000 })
  await expect(page.getByRole('cell', { name: 'invalid gateway request' })).toBeVisible()

  runtimeFails = false
  await alert.getByRole('button', { name: 'Retry' }).click()
  await expect(page.getByText('Runtime output recovered', { exact: true })).toBeVisible()
  gatewayFails = true
  await page.clock.fastForward(3100)
  await expect(alert).toContainText('Refusal history unavailable')
  await expect(page.getByText('Runtime output recovered', { exact: true })).toBeVisible()
  await expect(page.getByRole('table', { name: 'Gateway refusals' })).toHaveCount(0)
  await expect(page.getByText('No gateway refusals', { exact: true })).toHaveCount(0)

  gatewayFails = false
  await alert.getByRole('button', { name: 'Retry' }).click()
  await expect(page.getByRole('cell', { name: 'invalid gateway request' })).toBeVisible()
  await expect(alert).toHaveCount(0)
})

test('sandbox logs pause and resume both refreshes together', async ({ context, page }) => {
  await isolateApi(context, administrator)
  let logOutput = 'Initial runtime message'
  let refusalReason = 'gateway access denied'
  let unavailable = false
  let logReads = 0
  let refusalReads = 0
  await page.route('**/api/v1/sandboxes/workspace/logs', (route) => {
    logReads += 1
    return unavailable ? route.fulfill({ status: 503, json: { error: 'Runtime logs unavailable' } })
      : route.fulfill({ contentType: 'text/plain', body: logOutput })
  })
  await page.route('**/api/v1/sandboxes/workspace/gateway-refusals', (route) => {
    refusalReads += 1
    return unavailable ? route.fulfill({ status: 503, json: { error: 'Refusal history unavailable' } })
      : route.fulfill({ json: [{ time: 1773915600, reason: refusalReason }] })
  })

  await page.clock.install()
  await page.goto('/sandboxes/workspace')
  await page.getByRole('button', { name: 'Logs', exact: true }).click()
  await expect(page.getByText('Initial runtime message', { exact: true })).toBeVisible()
  await expect(page.getByRole('cell', { name: 'gateway access denied' })).toBeVisible({ timeout: 5000 })

  const firstReads = [logReads, refusalReads]
  unavailable = true
  const failedResponses = Promise.all(['/logs', '/gateway-refusals'].map((suffix) =>
    page.waitForResponse((response) => response.url().endsWith(suffix) && response.status() === 503)))
  await page.clock.fastForward(3100)
  await failedResponses
  await page.getByRole('button', { name: 'Pause refresh' }).click()
  unavailable = false
  logOutput = 'Updated runtime message'
  refusalReason = 'model allowance exhausted'
  await page.clock.fastForward(9000)
  const alerts = page.getByRole('alert')
  await expect(alerts.filter({ hasText: 'Runtime logs unavailable' })).toBeVisible()
  await expect(alerts.filter({ hasText: 'Refusal history unavailable' })).toBeVisible()
  expect([logReads, refusalReads]).toEqual(firstReads.map((reads) => reads + 1))
  await expect(page.getByText('Initial runtime message', { exact: true })).toHaveCount(0)
  await expect(page.getByRole('table', { name: 'Gateway refusals' })).toHaveCount(0)

  await page.getByRole('button', { name: 'Resume refresh' }).click()
  await page.clock.fastForward(3100)
  await expect(page.getByText('Updated runtime message', { exact: true })).toBeVisible()
  await expect(page.getByRole('cell', { name: 'model allowance exhausted' })).toBeVisible()
})

test('switching origins cancels a late overview and closes the old terminal', async ({ context, page }) => {
  const secondOrigin = 'http://127.0.0.1:4174'
  const refusal = overview.refusals[0]
  await isolateApi(context, administrator, 'server', {
    overview: { ...overview, refusals: [{ ...refusal, reason: 'Second team refusal' }] },
    sandbox: { ...ownSandbox, id: 'second', name: 'second-workspace', state: 'running' },
  })
  let holdOverview = false
  let pendingOverview: Request | undefined
  let overviewCancelled = false
  let responseReleased = false
  let releaseOverview!: () => void
  const heldOverview = new Promise<void>((resolve) => { releaseOverview = resolve })
  await page.route('http://127.0.0.1:4173/api/v1/overview', async (route) => {
    if (!holdOverview) return route.fallback()
    pendingOverview = route.request()
    expect(pendingOverview.headers()['x-csrf-token']).toBe('session-local-to-origin')
    await heldOverview
    await route.fulfill({ json: { ...overview, refusals: [{ ...refusal, reason: 'Late first team refusal' }] } })
    responseReleased = true
  })
  page.on('requestfailed', (request) => {
    if (request === pendingOverview) overviewCancelled = true
  })
  let terminalClosed = false
  await page.routeWebSocket('ws://127.0.0.1:4173/api/v1/sandboxes/workspace/terminal', (socket) => {
    socket.onClose(() => { terminalClosed = true })
  })

  try {
    await page.goto('/sandboxes/workspace')
    const start = page.getByRole('button', { name: 'Start sandbox' })
    await expect(start).toBeVisible()
    holdOverview = true
    await start.click()
    await expect(page.getByRole('button', { name: 'Stop sandbox' })).toBeVisible()
    await page.getByRole('button', { name: 'Terminal', exact: true }).click()
    await expect(page.getByText('Connected', { exact: true })).toBeVisible()
    await expect.poll(() => pendingOverview?.url()).toBe('http://127.0.0.1:4173/api/v1/overview')

    await page.getByRole('button', { name: 'Switch instance' }).click()
    await page.getByRole('button', { name: 'Add instance' }).click()
    await page.getByLabel('Instance name').fill('Second team')
    await page.getByLabel('Instance address').fill(secondOrigin)
    await page.getByRole('button', { name: 'Save instance' }).click()
    await page.getByRole('button', { name: `Second team ${secondOrigin}`, exact: true }).click()
    await expect(page).toHaveURL(`${secondOrigin}/`)
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
    await expect(page.getByRole('table')).toHaveCount(0)
    await expect.poll(() => terminalClosed).toBe(true)
    await expect.poll(() => overviewCancelled).toBe(true)

    await page.getByLabel('Username').fill('alice')
    await page.getByLabel('Password').fill('test-password')
    await page.getByRole('button', { name: 'Sign in' }).click()
    await expect(page.getByRole('row', { name: /second-workspace/ })).toBeVisible()
    await expect(page.getByText('Second team refusal', { exact: true })).toBeVisible()
    releaseOverview()
    await expect.poll(() => responseReleased).toBe(true)
    await expect(page.getByRole('row', { name: /second-workspace/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /my-workspace/ })).toHaveCount(0)
    await expect(page.getByText('Second team refusal', { exact: true })).toBeVisible()
    await expect(page.getByText('Late first team refusal', { exact: true })).toHaveCount(0)
  } finally {
    releaseOverview()
  }
})

test('local session consumes its launch token and can start and attach to a sandbox', async ({ context, page }) => {
  await isolateApi(context, { ...administrator, username: 'local' }, 'local')
  const teamRequests: string[] = []
  page.on('request', (request) => {
    const { pathname } = new URL(request.url())
    if (/^\/api\/v1\/(quotas|tokens)(\/|$)/.test(pathname)) teamRequests.push(pathname)
  })
  let resize: string | Buffer | undefined
  await page.routeWebSocket('**/api/v1/sandboxes/workspace/terminal', (socket) => {
    socket.onMessage((data) => { resize = data })
  })
  await page.goto('/sandboxes')
  await expect(page.getByRole('heading', { name: 'Open local session' })).toBeVisible()
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([])
  await page.goto('/#token=local-test-token')
  await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible()
  await expect(page).toHaveURL('http://127.0.0.1:4173/')
  await expect(page.getByRole('link', { name: 'Users', exact: true })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Personal API tokens' })).toHaveCount(0)
  await page.goto('/users')
  await expect(page.getByText('Page unavailable')).toBeVisible()
  await page.getByRole('link', { name: 'Settings', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Capacity limits' })).toBeVisible()
  await expect(page.getByLabel('Active sandboxes per user')).toHaveCount(0)
  await expect(page.getByRole('heading', { name: 'API tokens' })).toHaveCount(0)
  await page.getByRole('link', { name: 'Sandboxes', exact: true }).click()
  await page.getByRole('link', { name: 'my-workspace' }).click()
  await page.getByRole('button', { name: 'Start sandbox' }).click()
  await expect(page.getByRole('button', { name: 'Stop sandbox' })).toBeVisible()
  await page.getByRole('button', { name: 'Terminal', exact: true }).click()
  await expect(page.getByText('Connected', { exact: true })).toBeVisible()
  await expect.poll(() => resize ? JSON.parse(String(resize)).cols : 0).toBeGreaterThan(0)
  expect(teamRequests).toEqual([])
})

test('granted models show personal rolling allowances on a narrow screen', async ({ context, page }) => {
  await page.setViewportSize({ width: 375, height: 812 })
  await isolateApi(context)
  await context.route('**/api/v1/models', (route) => route.fulfill({ json: [
    { id: 'capped', name: 'Capped', version: 1, used: 1200, daily_limit: 2000, requests_used: 3, request_limit: 8 },
    { id: 'unlimited', name: 'Uncapped', version: 1, used: 0, daily_limit: 0, requests_used: 0, request_limit: 0 },
    { id: 'legacy', name: 'Preserved', version: 1, used: 500, daily_limit: 1000 },
    { id: 'private', name: 'Other account model', version: 1, used: 712, daily_limit: 1500,
      requests_used: 4, request_limit: 5, public: false, users: ['bob'], groups: [], provider_id: 'private-provider' },
  ] }))

  await page.goto('/models')
  await page.getByLabel('Username').fill('alice')
  await page.getByLabel('Password').fill('test-password')
  await page.getByRole('button', { name: 'Sign in' }).click()
  const table = page.getByRole('table', { name: 'Granted models' })
  await expect(table.getByRole('columnheader', { name: 'Tokens used / limit' })).toBeVisible()
  await expect(table.getByRole('columnheader', { name: 'Requests used / limit' })).toBeVisible()
  await expect(page.getByText(/last 24 hours.*pending token reservations/)).toBeVisible()
  const capped = table.getByRole('row', { name: /Capped/ })
  await expect(capped.getByRole('cell', { name: '1,200 / 2,000', exact: true })).toBeVisible()
  await expect(capped.getByRole('cell', { name: '3 / 8', exact: true })).toBeVisible()
  await expect(table.getByRole('row', { name: /Uncapped/ }).getByRole('cell', { name: '0 / Unlimited' })).toHaveCount(2)
  await expect(table.getByRole('row', { name: /Preserved/ }).getByRole('cell', { name: 'Unavailable' })).toBeVisible()
  await expect(table.getByRole('row', { name: /Other account/ })).toHaveCount(0)
  await expect(table.getByRole('columnheader', { name: 'Provider' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Add model' })).toHaveCount(0)
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(375)
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([])
  await page.goto('/gateway')
  await expect(page.getByText('Page unavailable')).toBeVisible()
})

for (const mode of ['server', 'local'] as const) {
  test(`the ${mode} dashboard shows gateway activity and the administrator's personal model usage`, async ({ context, page }) => {
    await isolateApi(context, administrator, mode)
    let minuteRequests: number | undefined = 4
    await context.route('**/api/v1/gateway', (route) => route.fulfill({ json: {
      healthy: true, requests_last_minute: minuteRequests, requests: 27, errors: 2,
      sessions: [{ id: 'workspace.1', sandbox: 'my-workspace', model: 'Capped', used: 800 }],
    } }))
    await context.route('**/api/v1/models', (route) => route.fulfill({ json: [
      { id: 'capped', name: 'Capped', version: 1, provider_id: 'provider', upstream: 'upstream-model',
        used: 700, daily_limit: 1000, requests_used: 5, request_limit: 9, enforceable: true, public: true, users: [], groups: [] },
    ] }))

    await page.clock.install()
    await page.goto(mode === 'local' ? '/#token=local-test-token' : '/')
    await page.getByRole('link', { name: 'Gateway', exact: true }).click()
    const metric = (label: string) => page.getByText(label, { exact: true }).locator('..').getByRole('definition')
    const rate = metric('Requests (last 60 seconds)')
    await expect(rate).toHaveText('4')
    await expect(metric('Requests (last 24 hours)')).toHaveText('27')
    await expect(metric('Errors (last 24 hours)')).toHaveText('2')
    await expect(metric('Active sessions')).toHaveText('1')
    await expect(page.getByRole('table', { name: 'Gateway sessions' }).getByRole('columnheader', { name: 'Tokens used (last 24 hours)' })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Providers', exact: true })).toBeVisible()
    if (mode === 'server') {
      minuteRequests = 0
      await page.clock.fastForward(6100)
      await expect(rate).toHaveText('0')
      minuteRequests = undefined
      await page.clock.fastForward(6100)
      await expect(rate).toHaveText('Unavailable')
    }

    await page.getByRole('link', { name: 'Models', exact: true }).click()
    const model = page.getByRole('table', { name: 'Model catalog' }).getByRole('row', { name: /Capped/ })
    await expect(model.getByRole('cell', { name: '700 / 1,000', exact: true })).toBeVisible()
    await expect(model.getByRole('cell', { name: '5 / 9', exact: true })).toBeVisible()
    await expect(model.getByRole('button', { name: 'Probe' })).toBeVisible()
  })
}

for (const mode of ['server', 'local'] as const) {
  test(`the ${mode} dashboard persists its theme and passes accessibility scans`, async ({ context, page }) => {
    test.setTimeout(180000)
    await isolateApi(context, administrator, mode)
    await page.goto(mode === 'local' ? '/#token=local-test-token' : '/')
    const heading = page.getByRole('heading', { name: 'Overview', exact: true })
    const root = page.locator('html')
    await expect(heading).toBeVisible()
    await expect(root).toHaveClass(/\bdark\b/)
    await page.getByRole('button', { name: 'Enable light mode' }).click()
    await expect(root).not.toHaveClass(/\bdark\b/)
    await page.reload()
    await expect(heading).toBeVisible()
    await expect(root).not.toHaveClass(/\bdark\b/)
    expect((await new AxeBuilder({ page }).analyze()).violations, 'Light Overview').toEqual([])
    await page.getByRole('button', { name: 'Enable dark mode' }).click()
    await expect(root).toHaveClass(/\bdark\b/)

    for (const name of [
      'Overview', 'Sandboxes', 'Images', 'Models', 'Gateway', 'Templates',
      'Policies', 'Secrets', ...(mode === 'server' ? ['Users'] : []), 'Audit', 'Settings',
    ]) {
      if (name !== 'Overview') await page.getByRole('link', { name, exact: true }).click()
      await expect(page.getByRole('heading', { name, exact: true })).toBeVisible()
      const results = await new AxeBuilder({ page }).analyze()
      expect(results.violations, `Dark ${name}`).toEqual([])
    }
  })
}

test('administrators edit sparse group and user capacity and clear overrides', async ({ context, page }) => {
  await isolateApi(context, administrator)
  const account = { ...alice, id: 'alice-id' }
  const group = { id: 'dev-id', name: 'Developers', members: [account.id] }
  const quotas: Record<'users' | 'groups', Record<string, Record<string, number>>> = {
    users: { [account.id]: { cpu: 3 } }, groups: { [group.id]: { count: 5 } },
  }
  let holdQuotaRead: Promise<void> | undefined
  const updates: { endpoint: string; limits: Record<string, number> }[] = []
  await context.route('**/api/v1/**', async (route) => {
    const request = route.request()
    const endpoint = new URL(request.url()).pathname.replace('/api/v1', '')
    if (endpoint === '/users') return route.fulfill({ json: [account] })
    if (endpoint === '/groups') return route.fulfill({ json: [group] })
    if (endpoint === '/quotas' && request.method() === 'GET') {
      await holdQuotaRead
      return route.fulfill({ json: quotas })
    }
    const subject = endpoint.match(/^\/quotas\/(users|groups)\/([^/]+)$/)
    if (subject && request.method() === 'PUT') {
      expect(request.headers()['x-csrf-token']).toBe('session-local-to-origin')
      const family = subject[1] as keyof typeof quotas
      const limits = request.postDataJSON()
      updates.push({ endpoint, limits })
      if (Object.keys(limits).length) quotas[family][subject[2]] = limits
      else delete quotas[family][subject[2]]
      return route.fulfill({ json: limits })
    }
    return route.fallback()
  })

  await page.goto('/users')
  const groupAction = page.getByRole('button', { name: 'Edit capacity for Developers' })
  await expect(groupAction).toBeVisible()
  await groupAction.click()
  const dialog = page.getByRole('dialog', { name: 'Edit capacity' })
  await expect(dialog.getByLabel('Active sandboxes')).toHaveValue('5')
  await expect(dialog.getByLabel('CPU cores')).toHaveValue('')
  await expect(dialog).toContainText('largest allowance')
  await dialog.getByLabel('Memory (MB)').fill('4096')
  await dialog.getByRole('button', { name: 'Save changes' }).click()
  await expect(dialog).toHaveCount(0)

  const userAction = page.getByRole('button', { name: 'Edit capacity for alice' })
  await userAction.click()
  await expect(dialog.getByLabel('CPU cores')).toHaveValue('3')
  await expect(dialog.getByLabel('Active sandboxes')).toHaveValue('')
  await expect(dialog).toContainText('Leave a field blank')
  await dialog.getByLabel('CPU cores').fill('')
  await dialog.getByLabel('Allocated disk (MB)').fill('1000000001')
  await dialog.getByRole('button', { name: 'Save changes' }).click()
  await expect(dialog).toBeVisible()
  expect(updates).toHaveLength(1)
  await dialog.getByLabel('Allocated disk (MB)').fill('')
  await dialog.getByRole('button', { name: 'Save changes' }).click()
  await expect(dialog).toHaveCount(0)
  await userAction.click()
  await expect(dialog.getByLabel('CPU cores')).toHaveValue('')
  expect(updates).toEqual([
    { endpoint: '/quotas/groups/dev-id', limits: { count: 5, memory_mb: 4096 } },
    { endpoint: '/quotas/users/alice-id', limits: {} },
  ])
  await dialog.getByRole('button', { name: 'Close dialog' }).click()
  quotas.groups[group.id] = { count: 5, memory_mb: 8192 }
  let releaseQuotaRead!: () => void
  holdQuotaRead = new Promise((resolve) => { releaseQuotaRead = resolve })
  try {
    await groupAction.click()
    await expect(dialog.getByRole('status')).toContainText('Loading')
    await expect(dialog.getByLabel('Memory (MB)')).toHaveCount(0)
  } finally {
    releaseQuotaRead()
  }
  await expect(dialog.getByLabel('Memory (MB)')).toHaveValue('8192')
})

test('administrators inspect and revoke a selected account’s API tokens', async ({ context, page }) => {
  await isolateApi(context, administrator)
  const account = { ...alice, id: 'alice-id' }
  const token = {
    id: 'alice-token-id', user_id: account.id, name: 'Build agent', created_at: 1773915600,
    expires_at: 1776507600, last_used_at: null, revoked_at: null as number | null,
  }
  const tokens = [token]
  let holdTokenRead: Promise<void> | undefined
  await context.route('**/api/v1/**', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.pathname === '/api/v1/users') return route.fulfill({ json: [account, administrator] })
    if (url.pathname === '/api/v1/tokens' && url.searchParams.get('user_id') === account.id) {
      expect(request.method()).toBe('GET')
      await holdTokenRead
      return route.fulfill({ json: tokens })
    }
    if (url.pathname === '/api/v1/tokens/alice-token-id') {
      expect(request.method()).toBe('DELETE')
      expect(request.headers()['x-csrf-token']).toBe('session-local-to-origin')
      token.revoked_at = 1773915700
      return route.fulfill({ status: 204 })
    }
    return route.fallback()
  })

  await page.goto('/users')
  const action = page.getByRole('button', { name: 'Manage API tokens for alice' })
  await expect(action).toBeVisible()
  await action.click()
  const dialog = page.getByRole('dialog', { name: 'API tokens' })
  const row = dialog.getByRole('row', { name: /Build agent/ })
  await expect(row.getByText('Never used')).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Create token' })).toHaveCount(0)
  await row.getByRole('button', { name: 'Revoke Build agent' }).click()
  const confirmation = page.getByRole('dialog', { name: 'Revoke API token' })
  await confirmation.getByRole('button', { name: 'Cancel' }).click()
  await expect(row.getByRole('button', { name: 'Revoke Build agent' })).toBeVisible()
  await row.getByRole('button', { name: 'Revoke Build agent' }).click()
  await confirmation.getByRole('button', { name: 'Revoke token' }).click()
  await expect(row.getByText('Revoked', { exact: true })).toBeVisible()
  await dialog.getByRole('button', { name: 'Close dialog' }).click()
  await page.getByRole('button', { name: 'Manage API tokens for administrator' }).click()
  await expect(dialog.getByText('No API tokens')).toBeVisible()
  await expect(row).toHaveCount(0)
  await dialog.getByRole('button', { name: 'Close dialog' }).click()
  tokens.push({ ...token, id: 'alice-second-token-id', name: 'Release agent', revoked_at: null })
  let releaseTokenRead!: () => void
  holdTokenRead = new Promise((resolve) => { releaseTokenRead = resolve })
  try {
    await action.click()
    await expect(dialog.getByRole('status')).toContainText('Loading')
    await expect(dialog.getByRole('table')).toHaveCount(0)
  } finally {
    releaseTokenRead()
  }
  await expect(dialog.getByRole('row', { name: /Release agent/ })).toBeVisible()
})

test('personal API tokens show creation, expiry and last use', async ({ context, page }) => {
  await isolateApi(context, administrator)
  await context.route('**/api/v1/tokens', (route) => route.fulfill({ json: [{
    id: 'personal-id', user_id: administrator.id, name: 'CLI', created_at: 1773915600,
    expires_at: 1776507600, last_used_at: 1773919200, revoked_at: null,
  }] }))

  await page.goto('/settings')
  const table = page.getByRole('table', { name: 'API tokens' })
  const row = table.getByRole('row', { name: /CLI/ })
  await expect(table.getByRole('columnheader', { name: 'Created' })).toBeVisible()
  await expect(table.getByRole('columnheader', { name: 'Expires' })).toBeVisible()
  await expect(table.getByRole('columnheader', { name: 'Last used' })).toBeVisible()
  for (const timestamp of ['2026-03-19T10:20:00.000Z', '2026-04-18T10:20:00.000Z', '2026-03-19T11:20:00.000Z']) {
    await expect(row.locator(`time[datetime="${timestamp}"]`)).toBeVisible()
  }
})

test('administrators confirm account stops and resource-scoped restarts', async ({ context, page }) => {
  await isolateApi(context, administrator)
  const requests: string[] = []
  let savedTemplate: Record<string, unknown> | undefined
  const resources = {
    '/policies': [{ id: 'policy-one', name: 'Isolated egress', version: 2, default: 'deny', rules: [] }],
    '/templates': [{ id: 'template-one', name: 'Workspace definition', version: 2, image: 'registry.example/dev:1', cpu: 2, memory_mb: 1024 }],
    '/secrets': [{ id: 'secret-one', name: 'Registry access', version: 2, env: 'REGISTRY_TOKEN', hosts: ['registry.example'] }],
    '/providers': [{ id: 'provider-one', name: 'Provider A', version: 2, url: 'https://provider.example/v1', enabled: true }],
  }
  await context.route('**/api/v1/**', async (route) => {
    const request = route.request()
    const { pathname, search } = new URL(request.url())
    const endpoint = pathname.replace('/api/v1', '')
    if (request.method() === 'POST' && (endpoint.endsWith('/stop-sandboxes') || endpoint === '/sandboxes/restart-outdated')) {
      expect(request.headers()['x-csrf-token']).toBe('session-local-to-origin')
      requests.push(endpoint + search)
      return route.fulfill({ json: ['workspace'] })
    }
    if (endpoint === '/users') return route.fulfill({ json: [alice] })
    if (endpoint === '/templates' && request.method() === 'POST') {
      savedTemplate = request.postDataJSON()
      return route.fulfill({ json: { ...savedTemplate, id: 'template-two', version: 1 } })
    }
    if (endpoint === '/images') return route.fulfill({ json: [{
      reference: 'registry.example/dev:1', digest: 'sha256:0123', architecture: 'amd64', size: 1024,
      sandboxes: ['my-workspace'], templates: ['Pinned development template'],
    }] })
    if (endpoint in resources) return route.fulfill({ json: resources[endpoint as keyof typeof resources] })
    return route.fallback()
  })

  await page.goto('/users')
  const stop = page.getByRole('row', { name: /alice/ }).getByRole('button', { name: 'Stop all sandboxes' })
  await stop.click()
  await expect(page.getByRole('dialog')).toContainText('alice')
  await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click()
  expect(requests).toEqual([])
  await stop.click()
  await page.getByRole('dialog').getByRole('button', { name: 'Stop all sandboxes' }).click()
  await expect(page.getByRole('status')).toContainText('Stopped 1 sandbox.')

  for (const [section, name] of [
    ['Policies', 'Isolated egress'], ['Templates', 'Workspace definition'],
    ['Secrets', 'Registry access'], ['Gateway', 'Provider A'],
  ]) {
    await page.getByRole('link', { name: section, exact: true }).click()
    await page.getByRole('row', { name: new RegExp(name) }).getByRole('button', { name: 'Restart out-of-date' }).click()
    await expect(page.getByRole('dialog')).toContainText(name)
    await page.getByRole('dialog').getByRole('button', { name: 'Restart out-of-date' }).click()
    await expect(page.getByRole('status')).toContainText('Restarted 1 sandbox.')
  }
  expect(requests).toEqual([
    '/users/alice/stop-sandboxes',
    '/sandboxes/restart-outdated?kind=policies&id=policy-one',
    '/sandboxes/restart-outdated?kind=templates&id=template-one',
    '/sandboxes/restart-outdated?kind=secrets&id=secret-one',
    '/sandboxes/restart-outdated?kind=providers&id=provider-one',
  ])
  await page.getByRole('link', { name: 'Images', exact: true }).click()
  await expect(page.getByRole('cell', { name: /Pinned development template/ })).toBeVisible()

  await page.getByRole('link', { name: 'Templates', exact: true }).click()
  await page.getByRole('button', { name: 'Add template', exact: true }).click()
  const form = page.getByRole('dialog', { name: 'Add template' })
  await form.getByLabel('Name', { exact: true }).fill('Browser template')
  await form.getByLabel('Image reference').fill('registry.example/dev:1')
  await form.getByLabel('Network policy').selectOption('policy-one')
  await expect(form.getByLabel('CPU cores')).toHaveAttribute('max', '255')
  await form.getByRole('button', { name: 'Save changes' }).click()
  await expect(form).toHaveCount(0)
  expect(savedTemplate).toMatchObject({ name: 'Browser template', cpu: 2 })
  expect(savedTemplate).not.toHaveProperty('idle_seconds')
  expect(savedTemplate).not.toHaveProperty('lifetime_seconds')
  await page.getByRole('link', { name: 'Models', exact: true }).click()
  await page.getByRole('button', { name: 'Add model', exact: true }).first().click()
  await expect(page.getByRole('dialog')).toContainText('In demo mode, probing is manual.')
})

test('dashboard gates live restarts and unconfirmed quarantine deletion', async ({ context, page }) => {
  await isolateApi(context, administrator)
  let confirmed = false
  await context.route('**/api/v1/**', async (route) => {
    const { pathname } = new URL(route.request().url())
    if (pathname === '/api/v1/overview') return route.fulfill({ json: { ...overview, runtime: 'microsandbox' } })
    if (pathname === '/api/v1/sandboxes/workspace') return route.fulfill({ json: {
      ...ownSandbox, state: 'quarantined', quarantined: true, confirmed_stopped: confirmed,
    } })
    if (pathname === '/api/v1/sandboxes/managed') return route.fulfill({ json: {
      ...ownSandbox, id: 'managed', name: 'existing-managed-sandbox',
    } })
    if (pathname === '/api/v1/policies') return route.fulfill({ json: [{ id: 'policy', name: 'Live policy', version: 1, default: 'deny', rules: [] }] })
    return route.fallback()
  })
  await page.goto('/sandboxes/managed')
  await expect(page.getByRole('heading', { name: 'existing-managed-sandbox' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Start sandbox' })).toHaveCount(0)
  await page.goto('/sandboxes/workspace')
  await expect(page.getByRole('heading', { name: 'my-workspace' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Delete sandbox' })).toHaveCount(0)
  confirmed = true
  await page.reload()
  await expect(page.getByRole('button', { name: 'Delete sandbox' })).toBeVisible()

  await page.getByRole('link', { name: 'Policies' }).click()
  await expect(page.getByText('Live policy', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Restart out-of-date' })).toHaveCount(0)
  await page.getByRole('link', { name: 'Models', exact: true }).click()
  await page.getByRole('button', { name: 'Add model', exact: true }).first().click()
  await expect(page.getByRole('dialog')).toContainText('sample requests that may incur charges')
})

test('a partial restart reports the failure and refreshes changed sandboxes', async ({ context, page }) => {
  await isolateApi(context, administrator)
  let attempted = false
  await context.route('**/api/v1/**', async (route) => {
    const { pathname } = new URL(route.request().url())
    if (pathname === '/api/v1/sandboxes') return route.fulfill({ json: [{
      ...ownSandbox, state: attempted ? 'stopped' : 'running', outdated: !attempted,
    }] })
    if (pathname === '/api/v1/sandboxes/restart-outdated') {
      attempted = true
      return route.fulfill({ status: 503, json: {
        error: 'Some sandboxes could not restart', completed: ['other-id'], affected: ['workspace'],
      } })
    }
    return route.fallback()
  })
  await page.goto('/sandboxes')
  await page.getByRole('button', { name: 'Restart out-of-date' }).click()
  const dialog = page.getByRole('dialog', { name: 'Restart out-of-date' })
  await dialog.getByRole('button', { name: 'Restart out-of-date' }).click()
  await expect(dialog.getByRole('alert')).toHaveText('Some sandboxes could not restart')
  await expect(dialog).toContainText('Completed 1. Failed to complete 1.')
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(page.getByRole('row', { name: /my-workspace stopped/ })).toBeVisible()
})

test('same-origin sign-in and sign-out clear peer sessions and close their terminals', async ({ context, page }) => {
  const bob = { id: 'bob', username: 'bob', admin: true }
  let activeUser: typeof alice | undefined
  let pendingRead = false
  let abortedRead = false
  let blockReads = false
  let releaseRead!: () => void
  const blockedRead = new Promise<void>((resolve) => { releaseRead = resolve })
  const authenticatedReads: string[] = []
  const peer = await context.newPage()
  let open = false
  let closed = false
  await page.routeWebSocket('**/api/v1/sandboxes/workspace/terminal', (socket) => {
    open = true
    socket.onClose(() => { closed = true })
  })
  page.on('requestfailed', (request) => {
    if (pendingRead && request.url().endsWith('/api/v1/sandboxes/workspace')) abortedRead = true
  })
  await context.route('**/api/v1/**', async (route) => {
    const { pathname } = new URL(route.request().url())
    const headers = route.request().headers()
    if (pathname === '/api/v1/status') return route.fulfill({ json: { mode: 'server' } })
    if (pathname === '/api/v1/login') {
      activeUser = route.request().postDataJSON().username === 'alice' ? alice : bob
      return route.fulfill({ json: { user: activeUser, csrf: 'session-' + activeUser.id } })
    }
    if (!activeUser) return route.fulfill({ status: 401, json: { error: 'Sign in required' } })
    if (pathname === '/api/v1/logout') {
      activeUser = undefined
      return route.fulfill({ status: 204 })
    }
    if (pathname === '/api/v1/me') return route.fulfill({ json: { ...activeUser, csrf: 'session-' + activeUser.id, groups: [] } })
    if (pathname === '/api/v1/overview') return route.fulfill({ json: overview })
    if (pathname === '/api/v1/sandboxes/workspace') {
      authenticatedReads.push(headers['x-csrf-token'] ?? '')
      if (blockReads) {
        pendingRead = true
        await blockedRead
      }
      return route.fulfill({ json: { ...ownSandbox, state: 'running' } }).catch(() => undefined)
    }
    return route.fulfill({ json: [] })
  })

  try {
    await Promise.all([page.goto('/sandboxes/workspace'), peer.goto('/')])
    await expect(peer.getByRole('heading', { name: 'Sign in' })).toBeVisible()
    await page.getByLabel('Username').fill('alice')
    await page.getByLabel('Password').fill('test-password')
    await page.getByRole('button', { name: 'Sign in' }).click()
    await page.getByRole('button', { name: 'Terminal', exact: true }).click()
    await expect.poll(() => open).toBe(true)
    blockReads = true
    await expect.poll(() => pendingRead, { timeout: 15000 }).toBe(true)

    await peer.getByLabel('Username').fill('bob')
    await peer.getByLabel('Password').fill('test-password')
    await peer.getByRole('button', { name: 'Sign in' }).click()
    await expect(peer.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
    await expect(page.getByText('my-workspace')).toHaveCount(0)
    await expect.poll(() => closed).toBe(true)
    await expect.poll(() => abortedRead).toBe(true)
    expect(authenticatedReads).toContain('session-alice')

    blockReads = false
    releaseRead()
    await page.goto('/')
    await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible()
    await peer.getByRole('button', { name: 'Sign out' }).click()
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  } finally {
    releaseRead()
  }
})

test('Files waits for a running sandbox and drops stale dialogs after restarts', async ({ context, page }) => {
  await isolateApi(context, administrator)
  let generation = 1
  let state = 'stopped'
  const requests: string[] = []
  await page.route('**/api/v1/sandboxes/workspace', route =>
    route.fulfill({ json: { ...ownSandbox, generation, state } }))
  await page.route('**/api/v1/sandboxes/workspace/files?*', route => {
    const params = new URL(route.request().url()).searchParams
    requests.push(params.get('generation') ?? 'missing')
    return params.has('download')
      ? route.fulfill({ body: 'old text', contentType: 'application/octet-stream' })
      : route.fulfill({ json: [{ name: 'notes', size: 8, directory: false }] })
  })
  await page.goto('/sandboxes/workspace')
  await page.getByRole('button', { name: 'Files', exact: true }).click()
  await expect(page.getByText('Start the sandbox to browse files')).toBeVisible()
  expect(requests).toEqual([])

  state = 'running'
  const edit = page.getByRole('button', { name: 'Edit notes' })
  await edit.click({ timeout: 12000 })
  await expect(page.getByLabel('File contents')).toHaveValue('old text')
  expect(requests).toEqual(['1', '1'])

  generation++
  await expect(page.getByRole('dialog')).toBeHidden({ timeout: 12000 })
  await page.getByRole('button', { name: 'Delete notes' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  generation++
  await expect(page.getByRole('dialog')).toBeHidden({ timeout: 12000 })
  await expect(edit).toBeVisible()
  expect(requests).toEqual(['1', '1', '2', '3'])
})
