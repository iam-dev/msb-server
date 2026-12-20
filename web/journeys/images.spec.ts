import { addPolicy, addTemplate, expect, launchSandbox, signIn, test } from './fixtures'

test('an administrator can clean up unused images while retaining a stopped workspace', async ({ team, page }) => {
  const policy = 'Cache test network'
  const template = 'Cache test template'
  const sandbox = 'cache-workspace'
  const base = 'docker.io/library/alpine:latest'
  const obsolete = 'registry.example.org/workspace:obsolete'
  const scratch = 'registry.example.org/workspace:scratch'
  const table = page.getByRole('table', { name: 'Image cache' })
  const row = (reference: string) => table.getByRole('row').filter({
    has: page.getByRole('cell', { name: reference, exact: true }),
  })
  const remove = (reference: string) => row(reference).getByRole('button', { name: 'Remove ' + reference, exact: true })
  const status = (message: string) => page.getByRole('status').filter({ hasText: message })
  const openImages = () => page.getByRole('link', { name: 'Images', exact: true }).click()

  await test.step('Stop a workspace and inspect the references that keep its image in use', async () => {
    await signIn(page, team)
    await addPolicy(page, policy)
    await addTemplate(page, { name: template, policy })
    await launchSandbox(page, { name: sandbox, template })
    await page.getByRole('button', { name: 'Stop sandbox', exact: true }).click()
    await expect(page.getByRole('button', { name: 'Start sandbox', exact: true })).toBeEnabled()
    await openImages()
    await expect(row(base)).toContainText(template)
    await expect(row(base)).toContainText(sandbox)
    await expect(remove(base)).toBeDisabled()
  })

  await test.step('Pull two disposable image tags', async () => {
    for (const reference of [obsolete, scratch]) {
      await page.getByRole('button', { name: 'Pull image', exact: true }).click()
      const pull = page.getByRole('dialog', { name: 'Pull image' })
      await pull.getByLabel('Image reference').fill(reference)
      await pull.getByRole('button', { name: 'Pull image' }).click()
      await expect(pull).toBeHidden()
      await expect(status('Pulled ' + reference + '.')).toBeVisible()
      await expect(remove(reference)).toBeEnabled()
    }
  })

  await test.step('Cancel a removal, reload, then confirm removal of only that tag', async () => {
    const dialog = page.getByRole('dialog', { name: 'Remove image' })
    await remove(obsolete).click()
    await expect(dialog).toContainText(obsolete)
    await page.keyboard.press('Escape')
    await expect(dialog).toBeHidden()
    await page.reload()
    await remove(obsolete).click()
    await dialog.getByRole('button', { name: 'Remove image' }).click()
    await expect(status('Removed ' + obsolete + '.')).toBeVisible()
    await expect(row(obsolete)).toHaveCount(0)
    await expect(row(scratch)).toBeVisible()
  })

  await test.step('Prune twice and verify the actual count and remaining associations', async () => {
    for (const result of ['Pruned 1 image.', 'Pruned 0 images.']) {
      await page.getByRole('button', { name: 'Prune cache' }).click()
      const dialog = page.getByRole('dialog', { name: 'Prune unused images' })
      await dialog.getByRole('button', { name: 'Prune unused images' }).click()
      await expect(status(result)).toBeVisible()
      await expect(row(scratch)).toHaveCount(0)
      await expect(remove(base)).toBeDisabled()
    }
    await page.reload()
    await expect(row(base)).toContainText(sandbox)
    await expect(row(base)).toContainText(template)
    await expect(row(scratch)).toHaveCount(0)
    await expect(row(obsolete)).toHaveCount(0)
  })

  await test.step('Match the removal request to its successful outcome', async () => {
    await page.getByRole('link', { name: 'Audit', exact: true }).click()
    const removal = page.getByRole('table', { name: 'Audit event log' }).getByRole('row').filter({
      has: page.getByRole('cell', { name: 'image.remove', exact: true }),
    })
    await expect(removal).toHaveCount(2)
    const operation = (outcome: string) => removal.filter({
      has: page.getByRole('cell', { name: outcome, exact: true }),
    }).getByRole('listitem').filter({ hasText: 'operation' })
    await expect(operation('started')).toBeVisible()
    await expect(operation('success')).toHaveText(await operation('started').innerText())
  })
})
