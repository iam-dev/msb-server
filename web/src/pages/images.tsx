import { useMutation, useQueryClient } from '@tanstack/react-query'
import type { ColumnDef } from '@tanstack/react-table'
import { Database, Download, Trash2 } from 'lucide-react'
import { useState } from 'react'
import type { Image, Template } from '@/lib/api'
import { useDashboard, useResource } from '@/lib/dashboard'
import { bytes } from '@/lib/utils'
import { DataTable } from '@/components/data-table'
import { ResourceForm } from '@/components/resource-form'
import { Button } from '@/components/ui/button'
import { Empty, ErrorMessage, Loading, PageHeading, Panel } from '@/components/ui/display'
import { Modal } from '@/components/ui/dialog'

export function Images() {
  const { api, user } = useDashboard()
  const cache = useQueryClient()
  const list = useResource<Image[]>('/images', { interval: 15000 })
  const templates = useResource<Template[]>('/templates', { enabled: user.admin })
  const [dialog, setDialog] = useState<{ type: 'pull' | 'prune' | 'remove'; image?: string } | null>(null)
  const mutation = useMutation({
    mutationFn: (reference?: string) => {
      switch (dialog?.type) {
        case 'pull': return api.request('/images', { method: 'POST', json: { reference } })
        case 'prune': return api.request('/images/prune', { method: 'POST' })
        case 'remove': return api.request('/images?' + new URLSearchParams({ reference: dialog.image ?? '' }), { method: 'DELETE' })
        default: throw new Error('Choose an image operation.')
      }
    },
    onSuccess: () => { setDialog(null); void cache.invalidateQueries({ queryKey: ['/images'] }) },
  })
  const open = (type: 'pull' | 'prune' | 'remove', image?: string) => { mutation.reset(); setDialog({ type, image }) }
  const columns: ColumnDef<Image>[] = [
    { accessorKey: 'reference', header: 'Image', cell: ({ row }) => <strong className="table-link"><Database size={16} />{row.original.reference}</strong> },
    { accessorKey: 'digest', header: 'Digest', cell: ({ row }) => <code className="truncate-code" title={row.original.digest}>{row.original.digest || '—'}</code> },
    { accessorKey: 'architecture', header: 'Architecture', cell: ({ row }) => row.original.architecture || '—' },
    { accessorKey: 'size', header: 'Size', cell: ({ row }) => bytes(row.original.size) },
  ]
  if (user.admin) columns.push({
    id: 'used', header: 'Used by', cell: ({ row }) => {
      const current = row.original
      const matches = (templates.data ?? []).filter((template) =>
        template.image === current.reference || Boolean(current.digest && template.image.endsWith('@' + current.digest)),
      )
      return <div className="image-references">
        {current.sandboxes?.length > 0 && <span>Sandboxes: {current.sandboxes.join(', ')}</span>}
        {matches.length > 0 && <span>Templates: {matches.map((template) => template.name).join(', ')}</span>}
        {!current.sandboxes?.length && !matches.length && '—'}
      </div>
    },
  }, {
    id: 'actions', header: 'Actions', cell: ({ row }) => <Button variant="ghost" size="icon"
      aria-label={'Remove ' + row.original.reference} onClick={() => open('remove', row.original.reference)}><Trash2 size={16} /></Button>,
  })
  return <div className="page-stack">
    <PageHeading title="Images" description="Inspect OCI images cached on this instance."
      actions={user.admin && <>
        <Button variant="secondary" onClick={() => open('prune')}><Trash2 size={16} /> Prune cache</Button>
        <Button onClick={() => open('pull')}><Download size={16} /> Pull image</Button>
      </>} />
    <Panel title="Image cache" icon={<Database size={17} />}>
      <ErrorMessage error={list.error} retry={() => void list.refetch()} />
      {list.isPending ? <Loading /> : list.data?.length ?
        <DataTable data={list.data} columns={columns} empty="No images cached" label="Image cache" />
        : !list.error && <Empty title="No images cached" description="Images appear here after they are pulled or used by a sandbox." />}
    </Panel>
    <Modal open={dialog !== null} onOpenChange={(value) => { if (!value) setDialog(null) }}
      title={dialog?.type === 'pull' ? 'Pull image' : dialog?.type === 'prune' ? 'Prune unused images' : 'Remove image'}
      description={dialog?.type === 'pull' ? 'Download an OCI image to the instance cache.'
        : dialog?.type === 'prune' ? 'Remove cached images without a sandbox or template reference.'
        : 'Remove ' + (dialog?.image ?? 'this image') + ' from the cache?'}>
      <ErrorMessage error={mutation.error} />
      {dialog?.type === 'pull' ? <ResourceForm fields={[{ key: 'reference', label: 'Image reference', required: true, wide: true }]}
        submit="Pull image" onSave={(value) => mutation.mutate(String(value.reference))} busy={mutation.isPending} />
        : <div className="form-footer"><Button variant="danger" disabled={mutation.isPending} onClick={() => mutation.mutate(undefined)}>
          {dialog?.type === 'prune' ? 'Prune unused images' : 'Remove image'}
        </Button></div>}
    </Modal>
  </div>
}
