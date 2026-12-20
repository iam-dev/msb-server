import AxeBuilder from '@axe-core/playwright'
import { expect, test, type BrowserContext } from '@playwright/test'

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

async function isolateApi(context: BrowserContext, role = alice, mode: 'local' | 'server' = 'server') {
  const active = new Set<number>(role.admin && mode === 'server' ? [4173] : [])
  let sandbox = { ...ownSandbox }
  await context.route('**/api/v1/**', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    const port = Number(url.port)
    const endpoint = url.pathname.replace('/api/v1', '')
    const method = request.method()
    const json = (body: unknown, status = 200) => route.fulfill({ json: body, status })

    if (endpoint === '/status') return json({ mode })
    if (endpoint === '/login' || endpoint === '/local/session') {
      expect(method).toBe('POST')
      expect(request.postDataJSON()).toEqual(endpoint === '/login'
        ? { username: 'alice', password: 'test-password' }
        : { token: 'local-test-token' })
      active.add(port)
      return json({ user: role, csrf: 'session-local-to-origin' })
    }
    if (!active.has(port)) return json({ error: 'Sign in required' }, 401)
    if (endpoint === '/me') return json({ ...role, csrf: 'session-local-to-origin', groups: [] })
    if (method !== 'GET') expect(request.headers()['x-csrf-token']).toBe('session-local-to-origin')

    switch (endpoint) {
      case '/overview': return json(overview)
      case '/sandboxes': return json([sandbox])
      case '/sandboxes/workspace': return json(sandbox)
      case '/sandboxes/workspace/start':
        sandbox = { ...sandbox, state: 'running' }
        return json(sandbox)
      case '/images':
        return json([{
          reference: 'registry.example/dev:1', digest: 'sha256:0123', architecture: 'amd64', size: 1024,
          sandboxes: ['my-workspace', 'another-users-private-sandbox'],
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

test('switching origins requires a separate sign-in before displaying data', async ({ context, page }) => {
  await isolateApi(context, administrator)
  let terminalOpen = false
  let terminalClosed = false
  await page.routeWebSocket('**/api/v1/sandboxes/workspace/terminal', (socket) => {
    terminalOpen = true
    socket.onClose(() => { terminalClosed = true })
  })
  await page.goto('/sandboxes/workspace')
  await page.getByRole('button', { name: 'Start sandbox' }).click()
  await expect(page.getByRole('button', { name: 'Stop sandbox' })).toBeVisible()
  await page.getByRole('button', { name: 'Terminal', exact: true }).click()
  await expect.poll(() => terminalOpen).toBe(true)
  await page.getByRole('button', { name: 'Switch instance' }).click()
  await page.getByRole('button', { name: 'Add instance' }).click()
  await page.getByLabel('Instance name').fill('Second team')
  await page.getByLabel('Instance address').fill('http://127.0.0.1:4174')
  await page.getByRole('button', { name: 'Save instance' }).click()
  await page.getByRole('button', { name: 'Second team http://127.0.0.1:4174', exact: true }).click()
  await expect(page).toHaveURL('http://127.0.0.1:4174/')
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  await expect(page.getByText('my-workspace')).toHaveCount(0)
  await expect.poll(() => terminalClosed).toBe(true)
})

test('local session consumes its launch token and hides multi-user pages', async ({ context, page }) => {
  await isolateApi(context, { ...administrator, username: 'local' }, 'local')
  await page.goto('/#token=local-test-token')
  await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible()
  await expect(page).toHaveURL('http://127.0.0.1:4173/')
  await expect(page.getByRole('link', { name: 'Users', exact: true })).toHaveCount(0)
})

test('each dashboard page passes an accessibility scan', async ({ context, page }) => {
  test.setTimeout(180000)
  await isolateApi(context, administrator)
  await page.goto('/')
  for (const name of [
    'Overview', 'Sandboxes', 'Images', 'Models', 'Gateway', 'Templates',
    'Policies', 'Secrets', 'Users', 'Audit', 'Settings',
  ]) {
    if (name !== 'Overview') await page.getByRole('link', { name, exact: true }).click()
    await expect(page.getByRole('heading', { name, exact: true })).toBeVisible()
    const results = await new AxeBuilder({ page }).analyze()
    expect(results.violations, name).toEqual([])
  }
})
