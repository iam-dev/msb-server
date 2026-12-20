import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { type Quota, type TeamQuotas, identifier } from '@/lib/api'
import { useDashboard } from '@/lib/dashboard'
import { type Entry, type FormField, ResourceForm } from './resource-form'
import { ErrorMessage, Loading } from './ui/display'

const fields: FormField[] = [
  { key: 'count', label: 'Active sandboxes' },
  { key: 'cpu', label: 'CPU cores' },
  { key: 'memory_mb', label: 'Memory (MB)' },
  { key: 'disk_mb', label: 'Allocated disk (MB)' },
].map((field) => ({ ...field, kind: 'number', min: 1, max: 1_000_000_000 }))

export function TeamCapacity({ scope, id, onSaved }: { scope: keyof TeamQuotas; id: string; onSaved: () => void }) {
  const { api } = useDashboard()
  const cache = useQueryClient()
  const quotas = useQuery({
    queryKey: ['/quotas'],
    queryFn: ({ signal }) => api.request<TeamQuotas>('/quotas', { signal }),
    refetchOnMount: 'always',
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
  const save = useMutation({
    mutationFn: (limits: Entry) =>
      api.request<Quota>('/quotas/' + scope + '/' + identifier(id), { method: 'PUT', json: limits }),
    onSuccess: () => cache.invalidateQueries({ queryKey: ['/quotas'], refetchType: 'none' }),
  })

  return <div className="form-stack">
    <div className="callout">
      <p>{scope === 'users'
        ? 'Leave a field blank to inherit the largest allowance from this user’s groups for that resource, or the per-user default in Settings if no group sets it.'
        : 'Members without a personal override use the largest allowance among their groups for each resource. Leave a field blank to omit this group’s allowance.'}</p>
      <p>Changes apply at the next start. Host ceilings always apply.</p>
    </div>
    <ErrorMessage error={quotas.error} retry={() => void quotas.refetch()} />
    <ErrorMessage error={save.error} />
    {!quotas.isFetchedAfterMount || quotas.isPending ? <Loading /> : quotas.isSuccess && <ResourceForm fields={fields} value={quotas.data[scope][id]}
      busy={save.isPending} onSave={(limits) => save.mutate(limits, { onSuccess: onSaved })} />}
  </div>
}
