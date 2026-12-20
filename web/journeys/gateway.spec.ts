import { randomUUID } from 'node:crypto'
import { test, expect, signIn, addPolicy, addTemplate, launchSandbox } from './fixtures'

test('administrator configures a gateway model and revokes its sandbox session', async ({ page, team }) => {
  const providerName = 'Journey provider'
  const baseUrl = 'https://provider.example.org/v1'
  const modelName = 'Journey model'
  const requestLimit = '25'
  const policyName = 'Gateway deny policy'
  const templateName = 'Gateway template'
  const sandboxName = 'gateway-workspace'
  const nav = page.getByRole('navigation', { name: 'Dashboard' })
  const providerRow = page.getByRole('table', { name: 'Providers', exact: true }).getByRole('row')
    .filter({ has: page.getByRole('cell', { name: providerName, exact: true }) })
  const sessionRow = page.getByRole('table', { name: 'Gateway sessions', exact: true }).getByRole('row')
    .filter({ has: page.getByRole('cell', { name: sandboxName, exact: true }) })

  await test.step('Sign in as the team administrator', async () => {
    await signIn(page, team)
  })

  await test.step('Add an enabled provider and check that its key is write-only', async () => {
    await nav.getByRole('link', { name: 'Gateway', exact: true }).click()
    await page.getByRole('button', { name: 'Add provider', exact: true }).first().click()
    const addProvider = page.getByRole('dialog', { name: 'Add provider' })
    await addProvider.getByLabel('Name', { exact: true }).fill(providerName)
    await addProvider.getByLabel('Base URL', { exact: true }).fill(baseUrl)
    const key = `dummy-${randomUUID()}`
    await addProvider.getByLabel('API key', { exact: true }).fill(key)
    await addProvider.getByRole('checkbox', { name: 'Enable provider' }).check()
    // Inspect the UI's actual responses. A blank password field alone
    // cannot show whether the API returned the provider key.
    const providerResponse = (method: string) => page.waitForResponse(response =>
      new URL(response.url()).pathname === '/api/v1/providers' && response.request().method() === method)
    const [created] = await Promise.all([
      providerResponse('POST'),
      addProvider.getByRole('button', { name: 'Save changes' }).click(),
    ])
    expect(created.ok()).toBe(true)
    expect((await created.text()).includes(key)).toBe(false)
    await expect(addProvider).toBeHidden()
    await expect(providerRow).toBeVisible()
    const [listed] = await Promise.all([providerResponse('GET'), page.reload()])
    expect(listed.ok()).toBe(true)
    const responseText = await listed.text()
    expect(responseText.includes(providerName)).toBe(true)
    expect(responseText.includes(key)).toBe(false)
    await expect(providerRow.getByRole('cell', { name: baseUrl, exact: true })).toBeVisible()
    await expect(providerRow.getByRole('cell', { name: 'Enabled', exact: true })).toBeVisible()

    await providerRow.getByRole('button', { name: `Edit ${providerName}`, exact: true }).click()
    const editProvider = page.getByRole('dialog', { name: 'Edit provider' })
    await expect(editProvider.getByLabel('Base URL', { exact: true })).toHaveValue(baseUrl)
    const replacementKey = editProvider.getByLabel('New API key', { exact: true })
    await expect(replacementKey).toHaveAttribute('type', 'password')
    await expect(replacementKey).toBeEmpty()
    await editProvider.getByRole('button', { name: 'Close dialog' }).click()
  })

  await test.step('Add a model with a request limit', async () => {
    await nav.getByRole('link', { name: 'Models', exact: true }).click()
    await page.getByRole('button', { name: 'Add model', exact: true }).first().click()
    const addModel = page.getByRole('dialog', { name: 'Add model' })
    await expect(addModel.getByText('In demo mode, probing is manual.')).toBeVisible()
    await addModel.getByLabel('Name', { exact: true }).fill(modelName)
    await addModel.getByLabel('Provider', { exact: true }).selectOption({ label: providerName })
    await addModel.getByLabel('Upstream model name', { exact: true }).fill('example-model')
    await addModel.getByLabel(/request limit$/i).fill(requestLimit)
    await addModel.getByRole('button', { name: 'Save changes' }).click()
    await expect(addModel).toBeHidden()

    const modelRow = page.getByRole('table', { name: 'Model catalog', exact: true }).getByRole('row')
      .filter({ has: page.getByRole('cell', { name: modelName, exact: true }) })
    await expect(modelRow.getByRole('cell', { name: providerName, exact: true })).toBeVisible()
    await expect(modelRow.getByRole('cell', { name: `0 / ${requestLimit}`, exact: true })).toBeVisible()
    await modelRow.getByRole('button', { name: `Edit ${modelName}`, exact: true }).click()
    const editModel = page.getByRole('dialog', { name: 'Edit model' })
    await expect(editModel.getByLabel(/request limit$/i)).toHaveValue(requestLimit)
    await editModel.getByRole('button', { name: 'Close dialog' }).click()
  })

  await test.step('Create a deny policy and a template with the gateway model', async () => {
    await addPolicy(page, policyName)
    await addTemplate(page, { name: templateName, policy: policyName, model: modelName })
  })

  await test.step('Launch a sandbox and find its active gateway session', async () => {
    await launchSandbox(page, { name: sandboxName, template: templateName, model: modelName })
    await nav.getByRole('link', { name: 'Gateway', exact: true }).click()
    await expect(sessionRow.getByRole('cell', { name: modelName, exact: true })).toBeVisible()
  })

  await test.step('Revoke the gateway session and verify that the sandbox stops', async () => {
    await sessionRow.getByRole('button', { name: 'Revoke', exact: true }).click()
    const revokeSession = page.getByRole('dialog', { name: 'Revoke gateway session' })
    await revokeSession.getByRole('button', { name: 'Revoke and stop sandbox', exact: true }).click()
    await expect(revokeSession).toBeHidden()
    await expect(page.getByText('No active gateway sessions', { exact: true })).toBeVisible()

    await nav.getByRole('link', { name: 'Sandboxes', exact: true }).click()
    const sandboxRow = page.getByRole('table', { name: 'Sandboxes', exact: true }).getByRole('row')
      .filter({ has: page.getByRole('link', { name: sandboxName, exact: true }) })
    await expect(sandboxRow.getByRole('cell', { name: 'stopped', exact: true })).toBeVisible()
  })

  await test.step('Disable the provider', async () => {
    await nav.getByRole('link', { name: 'Gateway', exact: true }).click()
    await providerRow.getByRole('button', { name: `Edit ${providerName}`, exact: true }).click()
    const editProvider = page.getByRole('dialog', { name: 'Edit provider' })
    await editProvider.getByRole('checkbox', { name: 'Enable provider' }).uncheck()
    await editProvider.getByRole('button', { name: 'Save changes' }).click()
    await expect(editProvider).toBeHidden()
    await expect(providerRow.getByRole('cell', { name: 'Disabled', exact: true })).toBeVisible()
  })
})
