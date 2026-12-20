import { expect, test as base, type Page } from '@playwright/test'
import { execFileSync, spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { stripVTControlCharacters } from 'node:util'

type Account = { url: string; username: string; password: string }
type Local = { open: (page: Page) => Promise<void> }

async function runServer(mode: 'local' | 'serve', use: (account: Account) => Promise<void>) {
  const bin = process.env.MSB_SERVER_BIN ?? resolve(import.meta.dirname, '../../target/debug/msb-server')
  const dir = await mkdtemp(join(tmpdir(), 'msb-journey-'))
  const key = join(dir, 'master.key')
  const username = 'admin'
  const password = randomBytes(32).toString('hex')
  try {
    await writeFile(key, randomBytes(32), { mode: 0o600 })
    const args = ['--data-dir', dir]
    if (mode === 'serve') {
      execFileSync(bin, [...args, 'init-admin', username, '--password-stdin'], { input: password, timeout: 30_000 })
    }
    const server = spawn(bin, [...args, mode, '--listen', '127.0.0.1:0', '--demo', '--master-key-file', key,
      ...(mode === 'local' ? ['--no-open'] : [])], { env: { ...process.env, RUST_LOG: 'info', NO_COLOR: '1' } })
    const closed = once(server, 'close')
    const lines = createInterface({ input: mode === 'local' ? server.stdout : server.stderr })
    const startup = setTimeout(() => lines.close(), 30_000)
    try {
      // The OS assigns each process a free port, including parallel test runs.
      const ready = async () => {
        for await (const line of lines) {
          if (mode === 'local' && /^http:\/\/127\.0\.0\.1:\d+\/#token=/.test(line)) return line
          const address = stripVTControlCharacters(line).match(/control server is listening address=(127\.0\.0\.1:\d+)/)
          if (mode === 'serve' && address) return 'http://' + address[1]
        }
        throw new Error('Demo service did not announce its address within 30 seconds')
      }
      const url = await Promise.race([ready(), closed.then(() => { throw new Error('Demo server stopped during startup') })])
      clearTimeout(startup)
      await use({ url, username, password })
    } finally {
      clearTimeout(startup)
      lines.close()
      server.kill()
      // A failure can leave a terminal socket open during graceful shutdown.
      const force = setTimeout(() => server.kill('SIGKILL'), 5_000)
      try { await closed } finally { clearTimeout(force) }
    }
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

export const test = base.extend<{ team: Account; local: Local }>({
  team: async ({}, use) => runServer('serve', use),
  local: async ({}, use) => runServer('local', async ({ url }) => {
    await use({ open: async page => {
      await page.goto(url)
      await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible()
    } })
  }),
})
export { expect }

export async function signIn(page: Page, account: Account) {
  await page.goto(account.url)
  await page.getByLabel('Username').fill(account.username)
  await page.getByLabel('Password').fill(account.password)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible()
}

async function navigate(page: Page, name: string) {
  await page.getByRole('navigation', { name: 'Dashboard' }).getByRole('link', { name, exact: true }).click()
}

export async function addPolicy(page: Page, name: string) {
  await navigate(page, 'Policies')
  await page.getByRole('button', { name: 'New policy' }).click()
  const dialog = page.getByRole('dialog', { name: 'Create policy' })
  await dialog.getByLabel('Policy name').fill(name)
  await expect(dialog.getByLabel('Default action')).toHaveValue('deny')
  await dialog.getByRole('button', { name: 'Save policy' }).click()
  await expect(page.getByRole('row').filter({ hasText: name })).toBeVisible()
}

type Template = { name: string; policy: string; model?: string; group?: string }
export async function addTemplate(page: Page, template: Template) {
  await navigate(page, 'Templates')
  await page.getByRole('button', { name: 'Add template', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Add template' })
  await dialog.getByLabel('Name', { exact: true }).fill(template.name)
  await dialog.getByLabel('Image reference').fill('alpine:latest')
  await dialog.getByLabel('Network policy').selectOption({ label: template.policy })
  if (template.group) await dialog.getByRole('checkbox', { name: template.group, exact: true }).check()
  if (template.model) await dialog.getByRole('checkbox', { name: template.model, exact: true }).check()
  await dialog.getByRole('button', { name: 'Save changes' }).click()
  await expect(page.getByRole('row').filter({ hasText: template.name })).toBeVisible()
}

export async function launchSandbox(page: Page, sandbox: { name: string; template: string; model?: string }) {
  await navigate(page, 'Sandboxes')
  await page.getByRole('button', { name: 'New sandbox' }).click()
  const dialog = page.getByRole('dialog', { name: 'Create sandbox' })
  await dialog.getByLabel('Sandbox name').fill(sandbox.name)
  await dialog.getByLabel('Template', { exact: true }).selectOption({ label: sandbox.template })
  if (sandbox.model) await dialog.getByLabel('Model', { exact: true }).selectOption({ label: sandbox.model })
  await dialog.getByRole('button', { name: 'Create sandbox' }).click()
  await expect(page.getByRole('heading', { name: sandbox.name, exact: true })).toBeVisible()
  await expect(page.getByText('running', { exact: true })).toBeVisible()
}
