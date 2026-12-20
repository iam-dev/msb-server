// Run against embedded assets and an ephemeral local process. No network mocks.
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { chromium, expect } from '@playwright/test'

const data = await mkdtemp(join(tmpdir(), 'msb-browser-'))
const server = spawn(process.argv[2] ?? '../target/debug/msb-server',
  ['--data-dir', data, 'local', '--demo', '--no-open'],
  { stdio: ['ignore', 'pipe', 'inherit'] })
const exit = once(server, 'exit')
let browser
try {
  const lines = createInterface({ input: server.stdout })
  const [address] = await Promise.race([
    once(lines, 'line'),
    exit.then(() => { throw new Error('server exited during startup') }),
  ])
  browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH })
  const page = await browser.newPage()
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  await page.goto(address, {timeout:60000})
  await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible({ timeout: 60000 })
  expect(new URL(page.url()).hash).toBe('')
  const { id, policyId, templateId } = await page.evaluate(async () => {
    const { csrf } = await (await fetch('/api/v1/me')).json()
    async function create(path, body) {
      const response = await fetch('/api/v1/' + path, { method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify(body) })
      if (!response.ok) throw new Error(path + ' returned ' + response.status)
      return await response.json()
    }
    const policy = await create('policies', { name: 'offline', default: 'deny', rules: [] })
    const template = await create('templates', { name: 'Alpine', image: 'alpine:latest',
      policy_id: policy.id, cpu: 1, memory_mb: 256 })
    const sandbox = await create('sandboxes', { name: 'demo-browser', template_id: template.id })
    return { id: sandbox.id, policyId: policy.id, templateId: template.id }
  })
  await page.goto(new URL('/sandboxes', address).href)
  await expect(page.getByText('demo-browser').first()).toBeVisible()
  await page.getByText('demo-browser').first().click()
  const value = (label) => page.locator('dt').filter({ hasText: new RegExp('^' + label + '$') }).locator('..').locator('dd')
  await expect(value('Template ID')).toHaveText(templateId)
  await expect(value('Policy ID')).toHaveText(policyId)
  await expect(value('Admission time')).toHaveText(/\d/)
  await expect(value('Secret versions')).toHaveText('None')
  await page.getByText('Terminal', { exact: true }).first().click()
  await expect(page.getByText('Connected', { exact: true })).toBeVisible({ timeout: 60000 })
  await page.setViewportSize({ width: 820, height: 900 })
  expect(await page.evaluate(async id => {
    const { csrf } = await (await fetch('/api/v1/me')).json()
    return (await fetch('/api/v1/sandboxes/' + id + '/stop', {
      method: 'POST', headers: { 'X-CSRF-Token': csrf }
    })).ok
  }, id)).toBe(true)
  expect(errors).toEqual([])
  console.log('Embedded dashboard, browser session, inventory and WebSocket passed')
} finally {
  await browser?.close()
  server.kill()
  await exit
  await rm(data, { force: true, recursive: true })
}
