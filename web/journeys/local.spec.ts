import { addPolicy, addTemplate, expect, launchSandbox, test } from './fixtures'

test('a local developer can set up, work in, and remove a sandbox', async ({ browser, page, local }) => {
  const policy = 'Local development network'
  const template = 'Local development template'
  const sandbox = 'local-workspace'
  const file = 'notes.txt'
  const initialContents = 'Local sandbox notes\n'
  const savedContents = 'Keep these notes across a stop and start.\n'
  const terminalMessage = 'Hello from the demo terminal'
  const overview = page.getByRole('heading', { name: 'Overview', exact: true })
  const openSession = page.getByRole('heading', { name: 'Open local session' })
  const stop = page.getByRole('button', { name: 'Stop sandbox', exact: true })
  const start = page.getByRole('button', { name: 'Start sandbox', exact: true })
  const editor = page.getByRole('dialog', { name: 'Edit file' })
  const fileContents = editor.getByRole('textbox', { name: 'File contents' })
  const editFile = page.getByRole('button', { name: `Edit ${file}`, exact: true })

  await test.step('Open a local session and check its navigation', async () => {
    await local.open(page)
    const origin = new URL(page.url()).origin
    await expect(page).toHaveURL(`${origin}/`)

    await page.reload()
    await expect(overview).toBeVisible()
    const navigation = page.getByRole('navigation', { name: 'Dashboard' })
    await expect(navigation.getByText('Local workspace', { exact: true })).toBeVisible()
    await expect(navigation.getByRole('link', { name: 'Users', exact: true })).toHaveCount(0)
    await expect(page.getByRole('button', { name: 'Personal API tokens' })).toHaveCount(0)

    const signedOutContext = await browser.newContext()
    try {
      const signedOutPage = await signedOutContext.newPage()
      await signedOutPage.goto(origin)
      await expect(signedOutPage.getByRole('heading', { name: 'Open local session' })).toBeVisible()
    } finally {
      await signedOutContext.close()
    }

    await page.goto(`${origin}/users`)
    await expect(page.getByText('Page unavailable', { exact: true })).toBeVisible()
    await page.getByRole('link', { name: 'Back to overview' }).click()
    await expect(overview).toBeVisible()
  })

  await test.step('Create a network policy and template, then launch a sandbox', async () => {
    await addPolicy(page, policy)
    await addTemplate(page, { name: template, policy })
    await launchSandbox(page, { name: sandbox, template })
    await expect(stop).toBeEnabled()
    await page.getByRole('button', { name: 'Policy', exact: true }).click()
    await expect(page.getByText('Default: deny', { exact: true })).toBeVisible()
  })

  await test.step('Connect to the terminal and find its output in Logs', async () => {
    await page.getByRole('button', { name: 'Terminal', exact: true }).click()
    await expect(page.getByText('Connected', { exact: true })).toBeVisible()
    await expect(page.getByRole('textbox', { name: 'Terminal input' })).toBeFocused()
    await page.keyboard.insertText(terminalMessage)

    await page.getByRole('button', { name: 'Logs', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'Sandbox logs' })).toBeVisible()
    await expect(page.getByText(terminalMessage, { exact: true })).toBeVisible()
    await expect(page.getByText('No gateway refusals', { exact: true })).toBeVisible()
  })

  await test.step('Upload a text file and save an edit', async () => {
    await page.getByRole('button', { name: 'Files', exact: true }).click()
    const [chooser] = await Promise.all([
      page.waitForEvent('filechooser'),
      page.getByRole('button', { name: 'Upload file', exact: true }).click(),
    ])
    await chooser.setFiles({ name: file, mimeType: 'text/plain', buffer: Buffer.from(initialContents) })
    await expect(page.getByText(file, { exact: true })).toBeVisible()
    await editFile.click()
    await expect(fileContents).toHaveValue(initialContents)
    await fileContents.fill(savedContents)
    await editor.getByRole('button', { name: 'Save file', exact: true }).click()
    await expect(editor).toBeHidden()
  })

  await test.step('Stop and start the sandbox and read back the saved file', async () => {
    await stop.click()
    await expect(page.getByText('stopped', { exact: true })).toBeVisible()
    await expect(start).toBeEnabled()
    await start.click()
    await expect(stop).toBeEnabled()
    await page.reload()
    await page.getByRole('button', { name: 'Files', exact: true }).click()
    await editFile.click()
    await expect(fileContents).toHaveValue(savedContents)
    await editor.getByRole('button', { name: 'Close dialog' }).click()
  })

  await test.step('Delete the stopped sandbox and sign out', async () => {
    await stop.click()
    await page.getByRole('button', { name: 'Delete sandbox', exact: true }).click()
    await page.getByRole('dialog', { name: 'Delete sandbox' })
      .getByRole('button', { name: 'Delete sandbox', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'Sandboxes', exact: true })).toBeVisible()
    await page.reload()
    await expect(page.getByText('No sandboxes found', { exact: true })).toBeVisible()

    await page.getByRole('button', { name: 'Sign out', exact: true }).click()
    await expect(openSession).toBeVisible()
    await page.reload()
    await expect(openSession).toBeVisible()
  })
})
