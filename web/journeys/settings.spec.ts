import { randomUUID } from 'node:crypto'
import type { Locator, Page } from '@playwright/test'
import { expect, signIn, test } from './fixtures'

function controls(page: Page) {
  return {
    cpu: page.getByLabel('Maximum CPU cores'),
    memory: page.getByLabel('Maximum memory (MB)', { exact: true }),
    saveLimits: page.getByRole('button', { name: 'Save changes', exact: true }),
    days: page.getByLabel('General audit retention (days)'),
    saveRetention: page.getByRole('button', { name: 'Save audit retention' }),
    confirmation: page.getByRole('dialog', { name: 'Shorten audit retention?' }),
  }
}

async function expectConflict(page: Page, submit: Locator) {
  const [response] = await Promise.all([
    page.waitForResponse((reply) => reply.url().endsWith('/api/v1/settings') && reply.request().method() === 'PUT'),
    submit.click(),
  ])
  expect(response.status()).toBe(409)
}

test('two administrators cannot overwrite newer limits or confirm an obsolete retention reduction', async ({ team, page, browser }) => {
  const partner = { url: team.url, username: 'second-admin', password: randomUUID() }
  await test.step('Create a second administrator', async () => {
    await signIn(page, team)
    await page.getByRole('link', { name: 'Users', exact: true }).click()
    await page.getByRole('button', { name: 'Add user' }).click()
    const dialog = page.getByRole('dialog', { name: 'Add user' })
    await dialog.getByLabel('Username').fill(partner.username)
    await dialog.getByLabel('Password').fill(partner.password)
    await dialog.getByLabel('Administrator').check()
    await dialog.getByRole('button', { name: 'Add user' }).click()
    await expect(dialog).toBeHidden()
  })

  const context = await browser.newContext()
  try {
    const peer = await context.newPage()
    const first = controls(page)
    const second = controls(peer)
    await test.step('Open the same settings in two independent sessions', async () => {
      await signIn(peer, partner)
      for (const tab of [page, peer]) {
        await tab.getByRole('link', { name: 'Settings', exact: true }).click()
        await expect(controls(tab).cpu).toHaveValue('16')
        await expect(controls(tab).days).toHaveValue('180')
      }
    })

    await test.step('Reject an old memory edit after the other admin changes CPU', async () => {
      await first.memory.fill('49152')
      await second.cpu.fill('27')
      await second.saveLimits.click()
      await expect(peer.getByText('Settings saved.', { exact: true })).toBeVisible()
      await expectConflict(page, first.saveLimits)
      await expect(page.getByText(/Your capacity edits were discarded/)).toBeVisible()
      await expect(first.cpu).toHaveValue('27')
      await expect(first.memory).toHaveValue('32768')
    })

    await test.step('Reject a reduction confirmed after the other admin lengthens retention', async () => {
      await first.days.fill('60')
      await first.saveRetention.click()
      await expect(first.confirmation).toContainText('180 to 60 days')
      await second.days.fill('210')
      await second.saveRetention.click()
      await expect(peer.getByText('Audit retention saved.', { exact: true })).toBeVisible()
      await expectConflict(page, first.confirmation.getByRole('button', { name: 'Shorten and save' }))
      await expect(page.getByText(/Your audit retention edits were discarded/)).toBeVisible()
      await expect(first.days).toHaveValue('210')
      await expect(first.saveRetention).toBeDisabled()
      await first.days.fill('60')
      await first.saveRetention.click()
      await expect(first.confirmation).toContainText('210 to 60 days')
      await first.confirmation.getByRole('button', { name: 'Cancel' }).click()
    })

    await test.step('Save a fresh memory edit and check both administrators’ changes after reload', async () => {
      await first.memory.fill('49152')
      await first.saveLimits.click()
      await expect(page.getByText('Settings saved.', { exact: true })).toBeVisible()
      await peer.reload()
      await expect(second.cpu).toHaveValue('27')
      await expect(second.memory).toHaveValue('49152')
      await expect(second.days).toHaveValue('210')
    })
  } finally {
    await context.close()
  }
})
