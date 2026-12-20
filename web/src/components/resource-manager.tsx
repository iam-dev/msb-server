import { useMutation, useQueryClient } from '@tanstack/react-query'
import type { ColumnDef } from '@tanstack/react-table'
import { Pencil, Plus, RotateCcw, Trash2 } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { identifier, type Overview, type Versioned } from '@/lib/api'
import { sandboxAvailability, useDashboard, useResource } from '@/lib/dashboard'
import { restartOutdatedPath, useSandboxBatch, type RestartScope } from './sandbox-batch'
import { DataTable } from './data-table'
import { ResourceForm, type Entry, type FormField } from './resource-form'
import { Button } from './ui/button'
import { Empty, ErrorMessage, Loading, Panel } from './ui/display'
import { Modal } from './ui/dialog'

export function ResourceManager<T extends Versioned>({
  endpoint, title, single, columns, fields, extraActions, help, restartKind,
}: {
  endpoint: string; title: string; single: string; columns: ColumnDef<T>[]
  fields: (editing?: T) => FormField[]; extraActions?: (entry: T) => ReactNode; help?: ReactNode
  restartKind?: RestartScope
}) {
  const { api, mode, user } = useDashboard()
  const overview = useResource<Overview>('/overview', { enabled: user.admin && !!restartKind, interval: 8000 })
  const { inventoryReady, demo } = sandboxAvailability(mode, overview.error ? undefined : overview.data)
  const restart = useSandboxBatch('restart', Boolean(restartKind && user.admin && inventoryReady && demo))
  const cache = useQueryClient()
  const query = useResource<T[]>(endpoint, { interval: 15000 })
  const [edit, setEdit] = useState<T | 'new' | null>(null)
  const [remove, setRemove] = useState<T | null>(null)
  const save = useMutation({
    mutationFn: (value: Entry) => api.request(
      edit && edit !== 'new' ? endpoint + '/' + identifier(edit.id) : endpoint,
      { method: edit === 'new' ? 'POST' : 'PUT', json: value },
    ),
    onSuccess: () => { setEdit(null); void cache.invalidateQueries({ queryKey: [endpoint] }) },
  })
  const erase = useMutation({
    mutationFn: (id: string) => api.request(endpoint + '/' + identifier(id), { method: 'DELETE' }),
    onSuccess: () => { setRemove(null); void cache.invalidateQueries({ queryKey: [endpoint] }) },
  })
  const create = () => { save.reset(); setEdit('new') }
  const action: ColumnDef<T> = {
    id: 'actions', header: 'Actions', cell: ({ row }) => <div className="actions row-actions">
      {restartKind && user.admin && inventoryReady && demo && <Button variant="secondary" size="sm" disabled={restart.pending}
        onClick={() => restart.ask(restartOutdatedPath({ kind: restartKind, id: row.original.id }),
          'Restart running out-of-date sandboxes associated with ' + row.original.name + '? Their active sessions will be interrupted.')}
      ><RotateCcw size={15} />{restart.label}</Button>}
      {extraActions?.(row.original)}
      <Button variant="ghost" size="icon" aria-label={'Edit ' + row.original.name}
        onClick={() => { save.reset(); setEdit(row.original) }}><Pencil size={15} /></Button>
      <Button variant="ghost" size="icon" aria-label={'Delete ' + row.original.name}
        onClick={() => { erase.reset(); setRemove(row.original) }}><Trash2 size={15} /></Button>
    </div>,
  }

  return <Panel title={title} action={<Button size="sm" onClick={create}><Plus size={16} /> Add {single}</Button>}>
    {help}
    {restart.feedback}
    <ErrorMessage error={query.error} retry={() => void query.refetch()} />
    {query.isPending ? <Loading /> : query.data?.length ?
      <DataTable data={query.data} columns={[...columns, action]} empty={'No ' + title.toLowerCase()} label={title} />
      : !query.error && <Empty title={'No ' + single + 's configured'} action={<Button size="sm" variant="secondary" onClick={create}>Add {single}</Button>} />}
    <Modal open={edit !== null} onOpenChange={(open) => { if (!open) setEdit(null) }}
      title={(edit === 'new' ? 'Add ' : 'Edit ') + single}
      description={edit && edit !== 'new' ? edit.name : 'Configure a new ' + single + ' for this instance.'}>
      <ErrorMessage error={save.error} />
      {edit && <ResourceForm fields={fields(edit === 'new' ? undefined : edit)}
        value={edit === 'new' ? undefined : { ...edit }} onSave={(value) => save.mutate(value)} busy={save.isPending}
      />}
    </Modal>
    <Modal open={remove !== null} onOpenChange={(open) => { if (!open) setRemove(null) }}
      title={'Delete ' + single} description={remove ? 'Remove ' + remove.name + ' from this instance?' : 'Remove this entry?'}>
      <ErrorMessage error={erase.error} />
      <div className="form-footer"><Button variant="danger" disabled={erase.isPending} onClick={() => remove && erase.mutate(remove.id)}>Delete {single}</Button></div>
    </Modal>
  </Panel>
}
