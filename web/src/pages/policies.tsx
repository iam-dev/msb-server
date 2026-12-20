import { useMutation, useQueryClient } from '@tanstack/react-query'
import { GitCompareArrows, History, Pencil, Plus, RotateCcw, ShieldCheck, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { identifier, type Overview, type Policy, type PolicyDraft } from '@/lib/api'
import { sandboxAvailability, useDashboard, useResource } from '@/lib/dashboard'
import { restartOutdatedPath, useSandboxBatch } from '@/components/sandbox-batch'
import { DataTable } from '@/components/data-table'
import { PolicyEditor } from '@/components/policy-editor'
import { Button } from '@/components/ui/button'
import { Badge, Empty, ErrorMessage, Loading, PageHeading, Panel } from '@/components/ui/display'
import { Modal } from '@/components/ui/dialog'
import { Field, Select } from '@/components/ui/form'

function draft({ name, rules, default: action }: PolicyDraft): PolicyDraft {
  return { name, rules, default: action }
}

export function Policies() {
  const { api, mode, user } = useDashboard()
  const overview = useResource<Overview>('/overview', { enabled: user.admin, interval: 8000 })
  const { inventoryReady, demo } = sandboxAvailability(mode, overview.error ? undefined : overview.data)
  const canRestart = user.admin && inventoryReady && demo
  const restart = useSandboxBatch('restart', canRestart)
  const cache = useQueryClient()
  const query = useResource<Policy[]>('/policies', { interval: 15000 })
  const [dialog, setDialog] = useState<{ type: 'edit' | 'history' | 'delete'; policy?: Policy } | null>(null)
  const endpoint = dialog?.policy ? '/policies/' + identifier(dialog.policy.id) : '/policies'
  const save = useMutation({
    mutationFn: (value: PolicyDraft) => api.request(endpoint, { method: dialog?.policy ? 'PUT' : 'POST', json: value }),
    onSuccess: () => { setDialog(null); void cache.invalidateQueries({ queryKey: ['/policies'] }) },
  })
  const remove = useMutation({
    mutationFn: () => api.request(endpoint, { method: 'DELETE' }),
    onSuccess: () => { setDialog(null); void cache.invalidateQueries({ queryKey: ['/policies'] }) },
  })
  const open = (type: 'edit' | 'history' | 'delete', policy?: Policy) => {
    save.reset(); remove.reset(); setDialog({ type, policy })
  }
  return <div className="page-stack">
    <PageHeading title="Policies" description="Manage ordered egress rules and compare immutable policy versions."
      actions={<Button onClick={() => open('edit')}><Plus size={16} /> New policy</Button>} />
    {restart.feedback}
    <Panel title="Network policies" icon={<ShieldCheck size={17} />}>
      <ErrorMessage error={query.error} retry={() => void query.refetch()} />
      {query.isPending ? <Loading /> : query.data?.length ?
        <DataTable data={query.data} empty="No policies configured" label="Network policies" columns={[
          { accessorKey: 'name', header: 'Policy', cell: ({ row }) => <strong>{row.original.name}</strong> },
          { accessorKey: 'version', header: 'Version', cell: ({ row }) => <Badge>v{row.original.version}</Badge> },
          { accessorKey: 'default', header: 'Default action', cell: ({ row }) => <Badge tone={row.original.default === 'deny' ? 'green' : 'amber'}>{row.original.default}</Badge> },
          { id: 'rules', header: 'Rules', cell: ({ row }) => row.original.rules.length },
          { id: 'actions', header: 'Actions', cell: ({ row }) => <div className="actions row-actions">
            {canRestart && <Button variant="secondary" size="sm" disabled={restart.pending}
              onClick={() => restart.ask(restartOutdatedPath({ kind: 'policies', id: row.original.id }),
                'Restart running out-of-date sandboxes associated with ' + row.original.name + '? Their active sessions will be interrupted.')}
            ><RotateCcw size={15} />{restart.label}</Button>}
            <Button size="sm" variant="secondary" onClick={() => open('history', row.original)}><History size={15} /> History</Button>
            <Button size="icon" variant="ghost" aria-label={'Edit ' + row.original.name} onClick={() => open('edit', row.original)}><Pencil size={15} /></Button>
            <Button size="icon" variant="ghost" aria-label={'Delete ' + row.original.name} onClick={() => open('delete', row.original)}><Trash2 size={15} /></Button>
          </div> },
        ]} /> : !query.error && <Empty title="No policies configured" description="Create a policy to define network access for your templates."
          action={<Button size="sm" variant="secondary" onClick={() => open('edit')}>Create first policy</Button>} />}
    </Panel>
    <Modal open={dialog !== null} onOpenChange={(value) => { if (!value) setDialog(null) }}
      title={dialog?.type === 'history' ? 'Policy history' : dialog?.type === 'delete' ? 'Delete policy' : dialog?.policy ? 'Edit policy' : 'Create policy'}
      description={dialog?.policy?.name ?? 'Configure the ordered rules for sandbox egress.'}>
      <ErrorMessage error={save.error || remove.error} />
      {dialog?.type === 'edit' && <PolicyEditor value={dialog.policy ? draft(dialog.policy) : { name: '', rules: [], default: 'deny' }}
        busy={save.isPending} onSave={(value) => save.mutate(value)} />}
      {dialog?.type === 'history' && <PolicyHistory endpoint={endpoint + '/history'} busy={save.isPending} restore={(value) => save.mutate(value)} />}
      {dialog?.type === 'delete' && <div className="form-footer">
        <Button variant="danger" disabled={remove.isPending} onClick={() => remove.mutate()}>Delete policy</Button>
      </div>}
    </Modal>
  </div>
}

function PolicyHistory({ endpoint, busy, restore }: { endpoint: string; busy: boolean; restore: (value: PolicyDraft) => void }) {
  const query = useResource<Policy[]>(endpoint)
  const [baseline, setBaseline] = useState('')
  const [selected, setSelected] = useState('')
  const entries = query.data ?? []
  const left = entries.find((item) => String(item.version) === baseline) ?? entries[0]
  const right = entries.find((item) => String(item.version) === selected) ?? entries[1] ?? left
  if (query.isPending) return <Loading />
  if (query.error) return <ErrorMessage error={query.error} retry={() => void query.refetch()} />
  if (!left || !right) return <Empty title="No saved versions" />
  const compare = (entry: Policy) => JSON.stringify(draft(entry), null, 2).split('\n')
  const before = compare(left)
  const after = compare(right)
  const choices = entries.map((item) => <option value={item.version} key={item.version}>Version {item.version}</option>)
  return <div className="form-stack">
    <div className="form-grid">
      <Field label="Base version">{(props) =>
        <Select {...props} value={left.version} onChange={(event) => setBaseline(event.target.value)}>{choices}</Select>
      }</Field>
      <Field label="Compare with">{(props) =>
        <Select {...props} value={right.version} onChange={(event) => setSelected(event.target.value)}>{choices}</Select>
      }</Field>
    </div>
    <div className="diff-view" aria-label="Policy differences">
      <pre aria-label={'Version ' + left.version}>{before.map((line, index) =>
        <span key={index} className={line === after[index] ? '' : 'diff-before'}>{line}{'\n'}</span>,
      )}</pre>
      <pre aria-label={'Version ' + right.version}>{after.map((line, index) =>
        <span key={index} className={line === before[index] ? '' : 'diff-after'}>{line}{'\n'}</span>,
      )}</pre>
    </div>
    <div className="form-footer"><Button variant="secondary" disabled={busy || right.version === entries[0]?.version} onClick={() => restore(draft(right))}>
      <GitCompareArrows size={16} /> Restore version {right.version}
    </Button></div>
  </div>
}
