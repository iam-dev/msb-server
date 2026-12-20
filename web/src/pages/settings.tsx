import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Settings2 } from 'lucide-react'
import { AuditRetention } from '@/components/audit-retention'
import { type Entry, type FormField, ResourceForm } from '@/components/resource-form'
import { ErrorMessage, Loading, PageHeading, Panel } from '@/components/ui/display'
import type { Settings as SettingsData } from '@/lib/api'
import { useDashboard, useResource } from '@/lib/dashboard'
import { ApiTokens } from './administration'

export default function Settings() {
  const { mode, api } = useDashboard()
  const cache = useQueryClient()
  const settings = useResource<SettingsData>('/settings')
  const saveSettings = async (json: Entry) => {
    const updated = await api.request<SettingsData>('/settings', { method: 'PUT', json })
    await cache.cancelQueries({ queryKey: ['/settings'] })
    cache.setQueryData(['/settings'], updated)
  }
  const mutate = useMutation({
    mutationFn: saveSettings,
    scope: { id: '/settings' },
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
  const capacity: Entry | undefined = settings.data && { ...settings.data }
  return <div className="page-stack">
    <PageHeading title="Settings" description="Manage capacity, audit retention, and account credentials for this instance." />
    <Panel title="Capacity limits" icon={<Settings2 size={17} />}>
      {settings.isPending ? <Loading /> : <div className="panel-body">
        <ErrorMessage error={settings.error || mutate.error} />
        {mutate.isSuccess && <p className="callout" role="status">Settings saved.</p>}
        {capacity && <ResourceForm key={JSON.stringify(limits.map(({ key }) => capacity[key]))}
          fields={limits} value={capacity} onSave={(value) => mutate.mutate(value)} busy={mutate.isPending} />}
      </div>}
    </Panel>
    <AuditRetention settings={settings.data} save={saveSettings} refresh={() => settings.refetch({ throwOnError: true })} />
    {mode === 'server' && <ApiTokens />}
  </div>
}
