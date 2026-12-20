import { randomUUID } from 'node:crypto'
import { addPolicy, addTemplate, expect, launchSandbox, signIn, test } from './fixtures'

test('a team administrator grants access, enforces capacity, and reviews activity', async ({ page, team, browser }) => {
  const member = { url: team.url, username: 'journey-member', password: randomUUID() }
  const group = 'Workspace engineers'
  const policy = 'Workspace egress'
  const template = 'Engineer workspace'
  const privateTemplate = 'Administrator workspace'
  const sandbox = 'team-workspace'
  const deniedSandbox = 'extra-workspace'
  const destination = 'registry.example.com'
  const adminNav = page.getByRole('navigation', { name: 'Dashboard' })
  const memberRow = page.getByRole('table', { name: 'User accounts' }).getByRole('row').filter({
    has: page.getByRole('cell', { name: member.username, exact: true }),
  })
  const groupRow = page.getByRole('table', { name: 'Groups' }).getByRole('row').filter({
    has: page.getByRole('cell', { name: group, exact: true }),
  })

  const usersUrl = await test.step('Sign in as the administrator and add a member and group', async () => {
    await signIn(page, team)
    await adminNav.getByRole('link', { name: 'Users' }).click()
    await page.getByRole('button', { name: 'Add user' }).click()
    const userDialog = page.getByRole('dialog', { name: 'Add user' })
    await userDialog.getByLabel('Username').fill(member.username)
    await userDialog.getByLabel('Password').fill(member.password)
    await userDialog.getByRole('button', { name: 'Add user' }).click()
    await expect(userDialog).toBeHidden()
    await expect(memberRow.getByRole('cell', { name: 'Member', exact: true })).toBeVisible()
    await expect(memberRow.getByRole('cell', { name: 'Active', exact: true })).toBeVisible()

    await page.getByRole('button', { name: 'Add group' }).click()
    const groupDialog = page.getByRole('dialog', { name: 'Add group' })
    await groupDialog.getByLabel('Group name').fill(group)
    await groupDialog.getByRole('button', { name: 'Save changes' }).click()
    await expect(groupDialog).toBeHidden()
    await groupRow.getByRole('button', { name: 'Members', exact: true }).click()
    const members = page.getByRole('dialog', { name: 'Manage group members' })
    await members.getByRole('button', { name: `Add ${member.username}` }).click()
    await expect(members.getByRole('button', { name: `Remove ${member.username}` })).toBeVisible()
    await members.getByRole('button', { name: 'Close dialog' }).click()
    await expect(memberRow.getByRole('cell', { name: group, exact: true })).toBeVisible()
    return page.url()
  })

  await test.step('Review a shorter retention window and verify the saved policy after reload', async () => {
    await adminNav.getByRole('link', { name: 'Settings', exact: true }).click()
    const general = page.getByLabel('General audit retention (days)')
    const gateway = page.getByLabel('Gateway audit retention (days)')
    await expect(general).toHaveValue('180')
    await expect(gateway).toHaveValue('30')
    await general.fill('120')
    await page.getByRole('button', { name: 'Save audit retention' }).click()
    const confirm = page.getByRole('dialog', { name: 'Shorten audit retention?' })
    await confirm.getByRole('button', { name: 'Shorten and save' }).click()
    await expect(page.getByRole('status').filter({ hasText: 'Audit retention saved' })).toBeVisible()
    await expect(confirm).toBeHidden()
    await page.reload()
    await expect(general).toHaveValue('120')
    await expect(gateway).toHaveValue('30')
    await adminNav.getByRole('link', { name: 'Users' }).click()
  })

  await test.step('Limit the group to one active sandbox', async () => {
    const editCapacity = groupRow.getByRole('button', { name: `Edit capacity for ${group}` })
    await editCapacity.click()
    const capacity = page.getByRole('dialog', { name: 'Edit capacity' })
    await capacity.getByRole('spinbutton', { name: 'Active sandboxes' }).fill('1')
    await capacity.getByRole('button', { name: 'Save changes' }).click()
    await expect(capacity).toBeHidden()
    await editCapacity.click()
    await expect(capacity.getByRole('spinbutton', { name: 'Active sandboxes' })).toHaveValue('1')
    await capacity.getByRole('button', { name: 'Close dialog' }).click()
  })

  await test.step('Create a network policy and grant a workspace template to the group', async () => {
    await addPolicy(page, policy)
    await addTemplate(page, { name: template, policy, group })
    await addTemplate(page, { name: privateTemplate, policy })
  })

  const memberContext = await browser.newContext()
  try {
    const memberPage = await memberContext.newPage()
    const memberNav = memberPage.getByRole('navigation', { name: 'Dashboard' })
    await test.step('Sign in as the member and check access to administrator pages', async () => {
      await signIn(memberPage, member)
      await expect(memberNav.getByRole('link', { name: 'Users', exact: true })).toHaveCount(0)
      await expect(memberNav.getByRole('link', { name: 'Audit', exact: true })).toHaveCount(0)
      await expect(memberNav.getByRole('link', { name: 'Settings', exact: true })).toHaveCount(0)
      await memberPage.goto(usersUrl)
      await expect(memberPage.getByText('Page unavailable', { exact: true })).toBeVisible()
      await memberPage.getByRole('link', { name: 'Back to overview' }).click()
    })

    const sandboxUrl = await test.step('Launch a sandbox from the group template and check the capacity limit', async () => {
      await launchSandbox(memberPage, { name: sandbox, template })
      const url = memberPage.url()
      await memberNav.getByRole('link', { name: 'Sandboxes', exact: true }).click()
      await memberPage.getByRole('button', { name: 'New sandbox' }).click()
      const dialog = memberPage.getByRole('dialog', { name: 'Create sandbox' })
      await dialog.getByLabel('Sandbox name').fill(deniedSandbox)
      const templates = dialog.getByRole('combobox', { name: 'Template', exact: true })
      await templates.selectOption({ label: template })
      await expect(templates.getByRole('option', { name: template, exact: true })).toHaveCount(1)
      await expect(templates.getByRole('option', { name: privateTemplate, exact: true })).toHaveCount(0)
      await dialog.getByRole('button', { name: 'Create sandbox' }).click()
      await expect(dialog.getByRole('alert')).toHaveText('user quota reached')
      await dialog.getByRole('button', { name: 'Close dialog' }).click()
      await memberPage.reload()
      const inventory = memberPage.getByRole('table', { name: 'Sandboxes', exact: true })
      await expect(inventory.getByRole('link', { name: sandbox, exact: true })).toBeVisible()
      await expect(inventory.getByRole('link', { name: deniedSandbox, exact: true })).toHaveCount(0)
      return url
    })

    await test.step('Edit the policy and compare the saved versions', async () => {
      await adminNav.getByRole('link', { name: 'Policies' }).click()
      const policyRow = page.getByRole('table', { name: 'Network policies' }).getByRole('row').filter({
        has: page.getByRole('cell', { name: policy, exact: true }),
      })
      await expect(policyRow.getByRole('cell', { name: 'v1', exact: true })).toBeVisible()
      await policyRow.getByRole('button', { name: `Edit ${policy}` }).click()
      const editor = page.getByRole('dialog', { name: 'Edit policy' })
      await editor.getByRole('button', { name: 'Add rule' }).click()
      await editor.getByLabel('Action 1').selectOption({ label: 'Deny' })
      await editor.getByLabel('Destination 1').fill(destination)
      await editor.getByRole('button', { name: 'Save policy' }).click()
      await expect(policyRow.getByRole('cell', { name: 'v2', exact: true })).toBeVisible()

      await policyRow.getByRole('button', { name: 'History' }).click()
      const history = page.getByRole('dialog', { name: 'Policy history' })
      await history.getByLabel('Base version').selectOption({ label: 'Version 1' })
      await history.getByLabel('Compare with').selectOption({ label: 'Version 2' })
      const firstVersion = history.getByLabel('Version 1', { exact: true })
      await expect(firstVersion).toContainText('"rules": []')
      await expect(history.getByLabel('Version 2', { exact: true })).toContainText(destination)
      await history.getByRole('button', { name: 'Close dialog' }).click()
    })

    await test.step('Find and stop the member’s running sandbox as the administrator', async () => {
      await adminNav.getByRole('link', { name: 'Sandboxes', exact: true }).click()
      const sandboxRow = page.getByRole('table', { name: 'Sandboxes', exact: true }).getByRole('row').filter({
        has: page.getByRole('link', { name: sandbox, exact: true }),
      })
      await expect(sandboxRow.getByRole('cell', { name: member.username, exact: true })).toBeVisible()
      await expect(sandboxRow.getByRole('cell', { name: 'running', exact: true })).toBeVisible()
      await expect(sandboxRow.getByRole('cell', { name: 'v1', exact: true })).toBeVisible()
      await expect(sandboxRow.getByText('Out of date', { exact: true })).toBeVisible()

      await adminNav.getByRole('link', { name: 'Users' }).click()
      await memberRow.getByRole('button', { name: 'Stop all sandboxes' }).click()
      const confirm = page.getByRole('dialog', { name: 'Stop all sandboxes' })
      await confirm.getByRole('button', { name: 'Stop all sandboxes' }).click()
      await expect(page.getByRole('status').filter({ hasText: 'Stopped 1 sandbox.' })).toBeVisible()
      await adminNav.getByRole('link', { name: 'Sandboxes', exact: true }).click()
      await expect(sandboxRow.getByRole('cell', { name: 'stopped', exact: true })).toBeVisible()
      await memberPage.goto(sandboxUrl)
      await expect(memberPage.getByRole('heading', { name: sandbox, exact: true })).toBeVisible()
      await expect(memberPage.getByText('stopped', { exact: true })).toBeVisible()
    })

    await test.step('Disable the member and verify their sign-in is revoked', async () => {
      await adminNav.getByRole('link', { name: 'Users' }).click()
      await memberRow.getByRole('button', { name: `Edit ${member.username}`, exact: true }).click()
      const account = page.getByRole('dialog', { name: 'Edit user' })
      await account.getByRole('checkbox', { name: 'Account active' }).uncheck()
      await account.getByRole('button', { name: 'Save changes' }).click()
      await expect(memberRow.getByRole('cell', { name: 'Disabled', exact: true })).toBeVisible()

      await memberPage.reload()
      await expect(memberPage.getByRole('heading', { name: 'Sign in' })).toBeVisible()
      await memberPage.getByLabel('Username').fill(member.username)
      await memberPage.getByLabel('Password').fill(member.password)
      await memberPage.getByRole('button', { name: 'Sign in', exact: true }).click()
      await expect(memberPage.getByRole('alert')).toHaveText('Invalid username or password')
    })

    await test.step('Review sandbox and account events in the audit log', async () => {
      await adminNav.getByRole('link', { name: 'Audit' }).click()
      const audit = page.getByRole('table', { name: 'Audit event log' })
      const search = page.getByRole('searchbox', { name: 'Search audit events' })
      const submit = page.getByRole('button', { name: 'Search', exact: true })
      await search.fill('settings.update')
      await submit.click()
      const retention = audit.getByRole('row').filter({
        has: page.getByRole('cell', { name: 'settings.update', exact: true }),
      })
      await expect(retention.getByRole('cell', { name: team.username, exact: true })).toBeVisible()
      await expect(retention.getByRole('listitem').filter({ hasText: 'audit_retention_days' })).toContainText('120')

      const stopRecord = audit.getByRole('row').filter({
        has: page.getByRole('cell', { name: 'sandbox.stop', exact: true }),
      })
      const sandboxId = new URL(sandboxUrl).pathname.replace('/sandboxes/', '')
      await search.fill(sandboxId)
      await submit.click()
      await expect(stopRecord.getByRole('cell', { name: team.username, exact: true })).toBeVisible()
      await expect(stopRecord.getByRole('cell', { name: sandboxId, exact: true })).toBeVisible()
      const startRecord = audit.getByRole('row').filter({
        has: page.getByRole('cell', { name: 'sandbox.start', exact: true }),
      }).filter({ has: page.getByRole('cell', { name: sandboxId, exact: true }) })
      await expect(startRecord.getByRole('cell', { name: member.username, exact: true })).toBeVisible()

      await search.fill('user quota reached')
      await submit.click()
      const quotaRecord = audit.getByRole('row').filter({
        has: page.getByRole('cell', { name: 'user quota reached', exact: true }),
      })
      await expect(quotaRecord.getByRole('cell', { name: 'sandbox.start', exact: true })).toBeVisible()
      await expect(quotaRecord.getByRole('cell', { name: 'denied', exact: true })).toBeVisible()

      await search.fill('access_revoked')
      await submit.click()
      const disabledRecord = audit.getByRole('row').filter({
        has: page.getByRole('cell', { name: 'user.update', exact: true }),
      })
      await expect(disabledRecord.getByRole('cell', { name: team.username, exact: true })).toBeVisible()
      await expect(disabledRecord.getByRole('cell', { name: 'access_revoked', exact: true })).toBeVisible()
      await expect(stopRecord).toHaveCount(0)
    })
  } finally {
    await memberContext.close()
  }
})
