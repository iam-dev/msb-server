import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { ApiError } from '@/lib/api'
import { useDashboard } from '@/lib/dashboard'
import { Button } from './ui/button'
import { Modal } from './ui/dialog'
import { ErrorMessage } from './ui/display'

export type RestartScope = 'policies' | 'templates' | 'secrets' | 'providers'

export function restartOutdatedPath(scope?: { kind: RestartScope; id: string }) {
  return '/sandboxes/restart-outdated' + (scope ? '?' + new URLSearchParams(scope) : '')
}

export function useSandboxBatch(operation: 'restart' | 'stop', available: boolean) {
  const { api } = useDashboard()
  const cache = useQueryClient()
  const [target, setTarget] = useState<{ endpoint: string; description: string } | null>(null)
  const [notice, setNotice] = useState('')
  const restart = operation === 'restart'
  const label = restart ? 'Restart out-of-date' : 'Stop all sandboxes'
  const batch = useMutation({
    mutationFn: (endpoint: string) => api.request<string[]>(endpoint, { method: 'POST' }),
    onSuccess: (ids) => {
      const verb = restart ? 'Restarted' : 'Stopped'
      setNotice(verb + ' ' + ids.length + (ids.length === 1 ? ' sandbox.' : ' sandboxes.'))
      setTarget(null)
    },
    onSettled: () => {
      void cache.invalidateQueries({ predicate: ({ queryKey: [path] }) =>
        typeof path === 'string' && (path === '/sandboxes' || path.startsWith('/sandboxes/')
          || path === '/overview' || path === '/gateway' || path === '/audit'),
      })
    },
  })
  const partial = batch.error instanceof ApiError ? batch.error.batch : undefined

  function ask(endpoint: string, description: string) {
    batch.reset()
    setNotice('')
    setTarget({ endpoint, description })
  }

  return {
    ask,
    label,
    pending: batch.isPending,
    feedback: <>
      {notice && <p className="callout" role="status">{notice}</p>}
      <Modal open={target !== null} onOpenChange={(open) => {
        if (!open && !batch.isPending) setTarget(null)
      }} title={label} description={target?.description ?? ''}>
        <ErrorMessage error={batch.error} />
        {partial && <p className="callout warning-callout">
          Completed {partial.completed.length}. Failed to complete {partial.affected.length}.
        </p>}
        {!available && <p className="callout warning-callout">This operation is currently unavailable.</p>}
        <div className="form-footer">
          <Button variant="secondary" disabled={batch.isPending} onClick={() => setTarget(null)}>Cancel</Button>
          <Button variant="danger" disabled={!available || batch.isPending || !target}
            onClick={() => target && batch.mutate(target.endpoint)}>{label}</Button>
        </div>
      </Modal>
    </>,
  }
}
