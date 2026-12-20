import { useMutation, useMutationState, useQueryClient } from '@tanstack/react-query'
import type { ColumnDef } from '@tanstack/react-table'
import { Database, Download, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { ApiError, type Image } from '@/lib/api'
import { useDashboard, useResource } from '@/lib/dashboard'
import { bytes } from '@/lib/utils'
import { DataTable } from '@/components/data-table'
import { ResourceForm } from '@/components/resource-form'
import { Button } from '@/components/ui/button'
import { Empty, ErrorMessage, Loading, PageHeading, Panel } from '@/components/ui/display'
import { Modal } from '@/components/ui/dialog'

type ImageDialog = { type: 'pull' | 'prune' } | { type: 'remove'; reference: string }
type ImageChange = { operation: ImageDialog; reference?: string }

class OfflineImageOperation extends Error {}

const imageList = '/images'
const imageMutation = { mutationKey: ['image-cache'] }
const pullFields = [{ key: 'reference', label: 'Image reference', required: true, wide: true }]
const missingImage = 'This image is no longer cached.'
const referencedImage = 'This image is now in use.'
const staleRemovalErrors: Partial<Record<number, string>> = { 404: missingImage, 409: referencedImage }

function isReferenced(image: Image) {
  return Boolean(image.sandboxes?.length || image.templates?.length)
}

export default function Images() {
  const { api, user } = useDashboard()
  const cache = useQueryClient()
  // A launch can populate the cache while the overview's snapshot is still fresh.
  const list = useResource<Image[]>(imageList, { interval: 15000, refetchOnMount: 'always' })
  const [dialog, setDialog] = useState<ImageDialog | null>(null)
  const [dismissedMutation, setDismissedMutation] = useState<number>()
  const latest = useMutationState({
    filters: imageMutation,
    select: ({ mutationId, state }) => ({
      id: mutationId,
      pending: state.status === 'pending',
      notice: typeof state.data === 'string' ? state.data : undefined,
      error: state.error,
      operation: (state.variables as ImageChange | undefined)?.operation,
    }),
  }).at(-1)
  const result = latest?.id === dismissedMutation ? undefined : latest
  const busy = latest?.pending === true
  const inventoryUnavailable = list.isPending || list.isError || list.isPaused
  const destructiveActionsDisabled = busy || inventoryUnavailable || list.isFetching
  const removeReference = dialog?.type === 'remove' ? dialog.reference : undefined
  const selected = removeReference === undefined ? undefined : list.data?.find((image) => image.reference === removeReference)
  const removalError = dialog?.type === 'remove' && (!selected ? missingImage : isReferenced(selected) ? referencedImage : null)
  const confirmationError = dialog && dialog.type !== 'pull' && inventoryUnavailable
    ? 'Refresh the image cache before trying again.'
    : removalError

  function close(submitted: ImageDialog) {
    setDialog((current) => current === submitted ? null : current)
  }

  function refresh(submitted: ImageDialog) {
    close(submitted)
    const inventory = { queryKey: [imageList] }
    void cache.cancelQueries(inventory).then(() => cache.invalidateQueries(inventory))
  }

  const mutation = useMutation({
    ...imageMutation,
    gcTime: 5 * 60 * 1000,
    networkMode: 'always',
    retry: false,
    mutationFn: async ({ operation, reference }: ImageChange) => {
      if (!navigator.onLine) throw new OfflineImageOperation('Reconnect and confirm the image operation again.')
      switch (operation.type) {
        case 'pull': {
          const pulled = await api.request<{ reference: string }>(imageList, { method: 'POST', json: { reference } })
          return 'Pulled ' + pulled.reference + '.'
        }
        case 'prune': {
          const removed = await api.request<string[]>(imageList + '/prune', { method: 'POST' })
          return 'Pruned ' + removed.length + (removed.length === 1 ? ' image.' : ' images.')
        }
        case 'remove':
          await api.request(imageList + '?' + new URLSearchParams({ reference: operation.reference }), { method: 'DELETE' })
          return 'Removed ' + operation.reference + '.'
      }
    },
    onSuccess: (_notice, { operation }) => refresh(operation),
    onError: (error, { operation }) => {
      if (error instanceof OfflineImageOperation) {
        close(operation)
      } else if (!(error instanceof ApiError) || error.status >= 500 || error.status === 404 || error.status === 409) {
        refresh(operation)
      }
    },
  })
  const error = result?.operation?.type === 'remove' && result.error instanceof ApiError
    ? staleRemovalErrors[result.error.status] ?? result.error
    : result?.error

  function open(operation: ImageDialog) {
    if (cache.isMutating(imageMutation)) return
    setDismissedMutation(latest?.id)
    setDialog(operation)
  }

  function submit(reference?: string) {
    if (!dialog || !user.admin || cache.isMutating(imageMutation) || confirmationError) return
    if (dialog.type !== 'pull' && list.isFetching) return
    mutation.mutate({ operation: dialog, reference })
  }

  const columns: ColumnDef<Image>[] = [
    { accessorKey: 'reference', header: 'Image', cell: ({ row }) => <strong className="table-link"><Database size={16} />{row.original.reference}</strong> },
    { accessorKey: 'digest', header: 'Digest', cell: ({ row }) => <code className="truncate-code" title={row.original.digest}>{row.original.digest || '—'}</code> },
    { accessorKey: 'architecture', header: 'Architecture', cell: ({ row }) => row.original.architecture || '—' },
    { accessorKey: 'size', header: 'Size', cell: ({ row }) => bytes(row.original.size) },
  ]
  if (user.admin) columns.push({
    id: 'used', header: 'Used by', cell: ({ row }) => {
      const current = row.original
      const templates = current.templates ?? []
      return <div className="image-references">
        {current.sandboxes?.length > 0 && <span>Sandboxes: {current.sandboxes.join(', ')}</span>}
        {templates.length > 0 && <span>Templates: {templates.join(', ')}</span>}
        {!current.sandboxes?.length && !templates.length && '—'}
      </div>
    },
  }, {
    id: 'actions', header: 'Actions', cell: ({ row }) => <Button variant="ghost" size="icon"
      aria-label={'Remove ' + row.original.reference} disabled={destructiveActionsDisabled || isReferenced(row.original)}
      onClick={() => open({ type: 'remove', reference: row.original.reference })}><Trash2 size={16} /></Button>,
  })
  return <div className="page-stack">
    <PageHeading title="Images" description="Inspect OCI images cached on this instance."
      actions={user.admin && <>
        <Button variant="secondary" disabled={destructiveActionsDisabled} onClick={() => open({ type: 'prune' })}><Trash2 size={16} /> Prune cache</Button>
        <Button disabled={busy} onClick={() => open({ type: 'pull' })}><Download size={16} /> Pull image</Button>
      </>} />
    <Panel title="Image cache" icon={<Database size={17} />}>
      <div role="status">
        {!dialog && (result?.notice || busy) && <p className="callout">{result?.notice ?? 'Updating image cache…'}</p>}
      </div>
      {!dialog && <ErrorMessage error={error} />}
      <ErrorMessage error={list.error} retry={() => void list.refetch()} />
      {list.isPending ? <Loading /> : list.data?.length ?
        <DataTable data={list.data} columns={columns} empty="No images cached" label="Image cache" />
        : !list.error && <Empty title="No images cached" description="Images appear here after they are pulled or used by a sandbox." />}
    </Panel>
    <Modal open={dialog !== null} closeDisabled={busy}
      onOpenChange={(value) => { if (!value && !cache.isMutating(imageMutation)) setDialog(null) }}
      title={dialog?.type === 'pull' ? 'Pull image' : dialog?.type === 'prune' ? 'Prune unused images' : 'Remove image'}
      description={dialog?.type === 'pull' ? 'Download an OCI image to the instance cache.'
        : dialog?.type === 'prune' ? 'Remove cached images without a sandbox or template reference.'
        : 'Remove ' + (removeReference ?? 'this image') + ' from the cache?'}>
      <ErrorMessage error={error ?? confirmationError} />
      {busy && <p className="callout" role="status">Updating image cache…</p>}
      {dialog?.type === 'pull' ? <ResourceForm fields={pullFields}
        submit="Pull image" onSave={(value) => submit(String(value.reference))} busy={busy} />
        : <div className="form-footer"><Button variant="danger" disabled={destructiveActionsDisabled || Boolean(confirmationError)} onClick={() => submit()}>
          {dialog?.type === 'prune' ? 'Prune unused images' : 'Remove image'}
        </Button></div>}
    </Modal>
  </div>
}
