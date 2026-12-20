import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Copy, KeyRound, Pencil, Plus, Settings2, Square, Trash2, UserPlus, Users as UsersIcon } from 'lucide-react'
import { useState } from 'react'
import { type Group, type IssuedToken, type Settings as SettingsData, type Token, type User, identifier } from '@/lib/api'
import { useDashboard, useResource } from '@/lib/dashboard'
import { useSandboxBatch } from '@/components/sandbox-batch'
import { DataTable } from '@/components/data-table'
import { type Entry, type FormField, ResourceForm } from '@/components/resource-form'
import { TeamCapacity } from '@/components/team-capacity'
import { AccountTokens, TokenTable, useTokenRevocation } from '@/components/token-list'
import { Button } from '@/components/ui/button'
import { Badge, Empty, ErrorMessage, Loading, PageHeading, Panel } from '@/components/ui/display'
import { Modal } from '@/components/ui/dialog'
import { Input } from '@/components/ui/form'

type UserDialog =
  | { type: 'create-user' }
  | { type: 'edit-user'; account: User }
  | { type: 'create-group' }
  | { type: 'edit-group' | 'members' | 'delete-group'; group: Group }
  | { type: 'capacity'; scope: 'users' | 'groups'; id: string; name: string }
  | { type: 'tokens'; account: User }

export function Users() {
  const { api, mode, user } = useDashboard()
  const canManageTeam = mode === 'server' && user.admin
  const stop = useSandboxBatch('stop', canManageTeam)
  const cache = useQueryClient()
  const accounts = useResource<User[]>('/users')
  const groups = useResource<Group[]>('/groups')
  const [dialog, setDialog] = useState<UserDialog | null>(null)
  const membership = useMutation({
    mutationFn: ({ group, member, add }: { group: Group; member: User; add: boolean }) =>
      api.request('/groups/' + identifier(group.id) + '/members/' + identifier(member.id), { method: add ? 'PUT' : 'DELETE' }),
    onSettled: () => { void cache.invalidateQueries({ queryKey: ['/groups'] }); void cache.invalidateQueries({ queryKey: ['/users'] }) },
  })
  const mutation = useMutation({
    mutationFn: (value?: Entry) => {
      switch (dialog?.type) {
        case 'create-user': return api.request('/users', { method: 'POST', json: value })
        case 'edit-user': return api.request('/users/' + identifier(dialog.account.id), { method: 'PATCH', json: value })
        case 'create-group': return api.request('/groups', { method: 'POST', json: value })
        case 'edit-group': return api.request('/groups/' + identifier(dialog.group.id), { method: 'PATCH', json: value })
        case 'delete-group': return api.request('/groups/' + identifier(dialog.group.id), { method: 'DELETE' })
        default: throw new Error('Choose an account operation.')
      }
    },
    onSuccess: () => {
      setDialog(null)
      void cache.invalidateQueries({ queryKey: ['/users'] })
      void cache.invalidateQueries({ queryKey: ['/groups'] })
    },
  })
  const open = (target: UserDialog) => { mutation.reset(); membership.reset(); setDialog(target) }
  const editingGroup = dialog && 'group' in dialog ? groups.data?.find((group) => group.id === dialog.group.id) ?? dialog.group : null
  const label = {
    'create-user': 'Add user', 'edit-user': 'Edit user', 'create-group': 'Add group',
    'edit-group': 'Rename group', members: 'Manage group members', 'delete-group': 'Delete group',
    capacity: 'Edit capacity', tokens: 'API tokens',
  }
  const subjectName = dialog?.type === 'capacity' ? dialog.name : dialog && 'account' in dialog ? dialog.account.username : editingGroup?.name

  return <div className="page-stack">
    <PageHeading title="Users" description="Manage accounts, groups, and capacity limits."
      actions={<Button onClick={() => open({ type: 'create-user' })}><UserPlus size={16} /> Add user</Button>} />
    {stop.feedback}
    <Panel title="User accounts" icon={<UsersIcon size={17} />}>
      <ErrorMessage error={accounts.error} retry={() => void accounts.refetch()} />
      {accounts.isPending ? <Loading /> : accounts.data && <DataTable data={accounts.data} label="User accounts" empty="No users" columns={[
        { accessorKey: 'username', header: 'Username', cell: ({ row }) => <strong>{row.original.username}</strong> },
        { accessorKey: 'admin', header: 'Role', cell: ({ row }) => <Badge>{row.original.admin ? 'Administrator' : 'Member'}</Badge> },
        { accessorKey: 'active', header: 'Status', cell: ({ row }) => <Badge tone={row.original.active !== false ? 'green' : 'neutral'}>{row.original.active !== false ? 'Active' : 'Disabled'}</Badge> },
        { id: 'groups', header: 'Groups', cell: ({ row }) => groups.data?.filter((group) => group.members?.includes(row.original.id)).map((group) => group.name).join(', ') || '—' },
        { id: 'actions', header: 'Actions', cell: ({ row }) => <div className="actions row-actions">
          {canManageTeam && <>
            <Button variant="secondary" size="sm" disabled={stop.pending}
              onClick={() => stop.ask('/users/' + identifier(row.original.id) + '/stop-sandboxes',
                'Stop all active sandboxes owned by ' + row.original.username + '? Their active sessions will be interrupted.')}
            ><Square size={15} />{stop.label}</Button>
            <Button variant="secondary" size="sm" aria-label={'Edit capacity for ' + row.original.username}
              onClick={() => open({ type: 'capacity', scope: 'users', id: row.original.id, name: row.original.username })}
            >Capacity</Button>
            <Button variant="secondary" size="sm" aria-label={'Manage API tokens for ' + row.original.username}
              onClick={() => open({ type: 'tokens', account: row.original })}
            >API tokens</Button>
          </>}
          <Button variant="ghost" size="icon" aria-label={'Edit ' + row.original.username} disabled={row.original.id === user.id}
            onClick={() => open({ type: 'edit-user', account: row.original })}><Pencil size={15} /></Button>
        </div> },
      ]} />}
    </Panel>
    <Panel title="Groups" action={<Button size="sm" variant="secondary" onClick={() => open({ type: 'create-group' })}><Plus size={16} /> Add group</Button>}>
      <ErrorMessage error={groups.error} retry={() => void groups.refetch()} />
      {groups.isPending ? <Loading /> : groups.data && <DataTable data={groups.data} label="Groups" empty="No groups configured" columns={[
        { accessorKey: 'name', header: 'Group' },
        { id: 'members', header: 'Members', cell: ({ row }) => row.original.members?.length ?? 0 },
        { id: 'actions', header: 'Actions', cell: ({ row }) => <div className="actions row-actions">
          <Button size="sm" variant="secondary" onClick={() => open({ type: 'members', group: row.original })}>Members</Button>
          {canManageTeam && <Button variant="secondary" size="sm" aria-label={'Edit capacity for ' + row.original.name}
            onClick={() => open({ type: 'capacity', scope: 'groups', id: row.original.id, name: row.original.name })}
          >Capacity</Button>}
          <Button variant="ghost" size="icon" aria-label={'Rename ' + row.original.name} onClick={() => open({ type: 'edit-group', group: row.original })}><Pencil size={15} /></Button>
          <Button variant="ghost" size="icon" aria-label={'Delete ' + row.original.name} onClick={() => open({ type: 'delete-group', group: row.original })}><Trash2 size={15} /></Button>
        </div> },
      ]} />}
    </Panel>
    <Modal open={dialog !== null} onOpenChange={(open) => { if (!open) setDialog(null) }}
      title={dialog ? label[dialog.type] : 'Manage accounts'}
      description={subjectName ?? 'Changes apply to this instance.'}>
      <ErrorMessage error={mutation.error || membership.error} />
      {canManageTeam && dialog?.type === 'capacity' && <TeamCapacity key={dialog.scope + '/' + dialog.id}
        scope={dialog.scope} id={dialog.id} onSaved={() => setDialog(null)} />}
      {canManageTeam && dialog?.type === 'tokens' && <AccountTokens key={dialog.account.id} account={dialog.account} />}
      {dialog?.type === 'create-user' && <ResourceForm fields={[
        { key: 'username', label: 'Username', required: true },
        { key: 'password', label: 'Password', kind: 'password', required: true },
        { key: 'admin', label: 'Administrator', kind: 'check' },
      ]} busy={mutation.isPending} onSave={(value) => mutation.mutate(value)} submit="Add user" />}
      {dialog?.type === 'edit-user' && <ResourceForm fields={[
        { key: 'admin', label: 'Administrator', kind: 'check' },
        { key: 'active', label: 'Account active', kind: 'check' },
      ]} value={{ ...dialog.account }} busy={mutation.isPending} onSave={(value) => mutation.mutate(value)} />}
      {(dialog?.type === 'create-group' || dialog?.type === 'edit-group') && <ResourceForm fields={[
        { key: 'name', label: 'Group name', required: true, wide: true },
      ]} value={editingGroup ? { name: editingGroup.name } : undefined} busy={mutation.isPending} onSave={(value) => mutation.mutate(value)} />}
      {dialog?.type === 'members' && editingGroup && <div className="member-list">
        {accounts.data?.map((account) => {
          const included = Boolean(editingGroup.members?.includes(account.id))
          return <div key={account.id}><strong>{account.username}</strong>
            <Button variant="secondary" size="sm" disabled={membership.isPending} onClick={() =>
              membership.mutate({ group: editingGroup, member: account, add: !included })
            }>{included ? 'Remove' : 'Add'}<span className="sr-only"> {account.username}</span></Button>
          </div>
        })}
      </div>}
      {dialog?.type === 'delete-group' && <div className="form-footer"><Button variant="danger" disabled={mutation.isPending}
        onClick={() => mutation.mutate(undefined)}>Delete group</Button></div>}
    </Modal>
  </div>
}

export function Settings() {
  const { mode, api } = useDashboard()
  const cache = useQueryClient()
  const settings = useResource<SettingsData>('/settings')
  const mutate = useMutation({
    mutationFn: (value: Entry) => api.request<SettingsData>('/settings', { method: 'PUT', json: value }),
    onSuccess: (value) => cache.setQueryData(['/settings'], value),
  })
  const limits: FormField[] = [
    { key: 'max_sandboxes', label: 'Maximum active sandboxes' },
    { key: 'max_cpu', label: 'Maximum CPU cores' },
    { key: 'max_memory_mb', label: 'Maximum memory (MB)' },
    { key: 'max_disk_mb', label: 'Maximum allocated disk (MB)' },
    ...(mode === 'server' ? [
      { key: 'max_per_user', label: 'Active sandboxes per user' },
      { key: 'user_cpu', label: 'CPU cores per user' },
      { key: 'user_memory_mb', label: 'Memory per user (MB)' },
      { key: 'user_disk_mb', label: 'Allocated disk per user (MB)' },
    ] : []),
  ].map((field) => ({ ...field, kind: 'number', min: 1, max: 1_000_000_000 }))
  return <div className="page-stack">
    <PageHeading title="Settings" description="Configure resource ceilings and account credentials for this instance." />
    <Panel title="Capacity limits" icon={<Settings2 size={17} />}>
      {settings.isPending ? <Loading /> : <div className="panel-body">
        <ErrorMessage error={settings.error || mutate.error} />
        {mutate.isSuccess && <p className="callout" role="status">Settings saved.</p>}
        {settings.data && <ResourceForm fields={limits} value={{ ...settings.data }} onSave={(value) => mutate.mutate(value)} busy={mutate.isPending} />}
      </div>}
    </Panel>
    {mode === 'server' && <ApiTokens />}
  </div>
}

export function ApiTokens() {
  const { api, user } = useDashboard()
  const cache = useQueryClient()
  const list = useResource<Token[]>('/tokens')
  const [dialog, setDialog] = useState<'new' | 'created' | Token | null>(null)
  const [secret, setSecret] = useState('')
  const [copied, setCopied] = useState(false)
  const issue = useMutation({
    mutationFn: ({ name, days }: Entry) => api.request<IssuedToken>('/tokens', {
      method: 'POST', json: { name, ...(typeof days === 'number' ? { expires_in_seconds: days * 86400 } : {}) },
    }),
    onSuccess: (result) => {
      setSecret(result.token)
      setCopied(false)
      setDialog('created')
      void cache.invalidateQueries({ queryKey: ['/tokens'] })
    },
  })
  const revoke = useTokenRevocation(user.id)
  return <Panel title="API tokens" icon={<KeyRound size={17} />}
    action={<Button size="sm" variant="secondary" onClick={() => { issue.reset(); setDialog('new') }}><Plus size={16} /> Create token</Button>}>
    <ErrorMessage error={list.error} />
    {list.isPending ? <Loading /> : list.data?.length ? <TokenTable tokens={list.data}
      onRevoke={(token) => { revoke.reset(); setDialog(token) }} /> :
      !list.error && <Empty title="No API tokens" description="Issue a token to authenticate msbctl or an API client." />}
    <Modal open={dialog !== null} onOpenChange={(open) => {
      if (!open) { setDialog(null); setSecret(''); issue.reset(); revoke.reset() }
    }} title={dialog === 'new' ? 'Create API token' : dialog === 'created' ? 'Copy your API token' : 'Revoke API token'}
      description={dialog === 'created' ? 'Save this token now. Its value appears only once.' : 'Manage a token for your account.'}>
      <ErrorMessage error={issue.error || revoke.error} />
      {dialog === 'new' && <ResourceForm fields={[
        { key: 'name', label: 'Token name', required: true },
        { key: 'days', label: 'Lifetime in days', kind: 'number', min: 1, max: 365, default: 30 },
      ]} submit="Create token" busy={issue.isPending} onSave={(value) => issue.mutate(value)} />}
      {dialog === 'created' && <div className="form-stack">
        <Input aria-label="New API token" readOnly value={secret} onFocus={(event) => event.target.select()} />
        <div className="form-footer"><Button variant="secondary" onClick={() => {
          void navigator.clipboard.writeText(secret).then(() => setCopied(true)).catch(() => setCopied(false))
        }}><Copy size={15} />{copied ? 'Copied' : 'Copy token'}</Button></div>
      </div>}
      {dialog && typeof dialog === 'object' && <div className="form-footer"><Button variant="danger" disabled={revoke.isPending}
        onClick={() => revoke.mutate(dialog.id, { onSuccess: () => setDialog(null) })}>Revoke {dialog.name}</Button></div>}
    </Modal>
  </Panel>
}
