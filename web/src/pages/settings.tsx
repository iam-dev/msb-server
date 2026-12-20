import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Settings2 } from 'lucide-react'
import { useState } from 'react'
import { AuditRetention } from '@/components/audit-retention'
import { type Entry, type FormField, ResourceForm } from '@/components/resource-form'
import { ErrorMessage, Loading, PageHeading, Panel } from '@/components/ui/display'
import { ApiError, type Settings as SettingsData } from '@/lib/api'
import { useDashboard, useResource } from '@/lib/dashboard'
import { ApiTokens } from './administration'

type SettingsSection = 'capacity' | 'audit retention'
type Conflict = { section: SettingsSection; previous?: SettingsData } & (
  { status: 'pending' | 'done' } | { status: 'failed'; error: unknown }
)

export default function Settings() {
  const { mode, api } = useDashboard()
  const cache = useQueryClient()
  const settings = useResource<SettingsData>('/settings')
  const [conflict, setConflict] = useState<Conflict>()
  const [capacityReset, setCapacityReset] = useState(0)

  async function reloadSettings(section: SettingsSection, previous?: SettingsData) {
    setConflict({ section, previous, status: 'pending' })
    try {
      await cache.resetQueries({ queryKey: ['/settings'], exact: true }, { throwOnError: true })
      setConflict({ section, previous, status: 'done' })
    } catch (error) {
      setConflict({ section, previous, status: 'failed', error })
    }
  }

  const mutation = useMutation({
    mutationFn: async ({ json }: { section: SettingsSection; json: Entry }) => {
      const updated = await api.request<SettingsData>('/settings', { method: 'PUT', json })
      await cache.cancelQueries({ queryKey: ['/settings'] })
      cache.setQueryData(['/settings'], updated)
    },
    scope: { id: '/settings' },
    onMutate: () => setConflict(undefined),
    onError: (error, { section }) => {
      if (!(error instanceof ApiError && error.status === 409)) return
      if (section === 'capacity') setCapacityReset((count) => count + 1)
      return reloadSettings(section, settings.data)
    },
  })
  const refreshRequired = conflict !== undefined && (conflict.status !== 'done' || !settings.data)
  const readError = (!conflict || conflict.status === 'done') && settings.error
  const saveError = conflict ? null : mutation.error
  const capacitySave = mutation.variables?.section === 'capacity'
  const retentionSave = mutation.variables?.section === 'audit retention'

  function save(section: SettingsSection, json: Entry) {
    if (!mutation.isPending && !refreshRequired) mutation.mutate({ section, json })
  }

  function clearResult() {
    if (!mutation.isPending) mutation.reset()
  }

  // Keep the hidden capacity form mounted during recovery to retain unrelated drafts.
  const displayedSettings = settings.data ?? conflict?.previous
  const capacity: Entry | undefined = displayedSettings && { ...displayedSettings }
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
  ].map((field) => ({
    ...field, kind: 'number', min: 1, max: 1_000_000_000, required: capacity?.[field.key] != null,
  }))
  return <div className="page-stack">
    <PageHeading title="Settings" description="Manage capacity, audit retention, and account credentials for this instance." />
    {conflict && <div className="form-stack">
      {conflict.status === 'pending' ? <Loading>Reloading settings…</Loading> : <p className="callout" role="status">
        Settings changed since you viewed them. Your {conflict.section} edits were discarded. Review the latest values and make a new edit.
      </p>}
      {conflict.status === 'failed' && <ErrorMessage error={conflict.error}
        retry={() => void reloadSettings(conflict.section, conflict.previous)} />}
    </div>}
    <Panel title="Capacity limits" icon={<Settings2 size={17} />}>
      {settings.isPending && !capacity ? <Loading /> : <div className="panel-body">
        <ErrorMessage error={readError || (capacitySave && saveError)}
          retry={readError ? () => void settings.refetch() : undefined} />
        {capacitySave && mutation.isSuccess && <p className="callout" role="status">Settings saved.</p>}
        {capacity && <div hidden={refreshRequired}>
          <ResourceForm key={JSON.stringify([capacityReset, ...limits.map(({ key }) => capacity[key])])}
            fields={limits} value={capacity} busy={capacitySave && mutation.isPending}
            disabled={mutation.isPending} requireChanges
            onEdit={capacitySave ? clearResult : undefined} onSave={(value) => {
              const version = settings.data?.version
              save('capacity', version === undefined ? value : { ...value, version })
            }} />
        </div>}
      </div>}
    </Panel>
    <AuditRetention settings={displayedSettings} blocked={refreshRequired} busy={mutation.isPending}
      saving={retentionSave && mutation.isPending}
      saved={retentionSave && mutation.isSuccess} error={retentionSave && saveError}
      onEdit={retentionSave ? clearResult : undefined} save={(value) => save('audit retention', value)} />
    {mode === 'server' && <ApiTokens />}
  </div>
}
