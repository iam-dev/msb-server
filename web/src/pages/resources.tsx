import { useMutation, useQueryClient } from '@tanstack/react-query'
import type { ColumnDef } from '@tanstack/react-table'
import { Activity, FlaskConical, KeyRound, Radio, ShieldOff } from 'lucide-react'
import { useState } from 'react'
import { type Gateway as GatewayData, type Group, type Model, type Overview, type Policy, type Provider, type Secret, type Template, type User, identifier } from '@/lib/api'
import { granted, Link, useDashboard, useResource } from '@/lib/dashboard'
import { memory, number } from '@/lib/utils'
import { DataTable } from '@/components/data-table'
import { type FormField, type Option } from '@/components/resource-form'
import { ResourceManager } from '@/components/resource-manager'
import { Button } from '@/components/ui/button'
import { Badge, Empty, ErrorMessage, Loading, PageHeading, Panel } from '@/components/ui/display'
import { Modal } from '@/components/ui/dialog'

const name: FormField = { key: 'name', label: 'Name', required: true }
const options = (records: { id: string; name: string }[] = []): Option[] =>
  records.map((record) => ({ value: record.id, label: record.name }))

function count(value?: number) {
  return value == null ? 'Unavailable' : number.format(value)
}

function allowance(used?: number, limit?: number) {
  if (used == null && limit == null) return 'Unavailable'
  return count(used) + ' / ' + (limit === 0 ? 'Unlimited' : count(limit))
}

function useGrantFields() {
  const { mode, user } = useDashboard()
  const enabled = mode === 'server' && user.admin
  const users = useResource<User[]>('/users', { enabled })
  const groups = useResource<Group[]>('/groups', { enabled })
  const grants: FormField[] = enabled ? [
    { key: 'public', label: 'Available to every active user', kind: 'check' },
    { key: 'users', label: 'Granted users', kind: 'choices', options: options(users.data?.map((record) => ({ ...record, name: record.username }))) },
    { key: 'groups', label: 'Granted groups', kind: 'choices', options: options(groups.data) },
  ] : []
  return grants
}

export function Templates() {
  const policies = useResource<Policy[]>('/policies')
  const secrets = useResource<Secret[]>('/secrets')
  const models = useResource<Model[]>('/models')
  const grants = useGrantFields()
  const fields: FormField[] = [
    name,
    { key: 'image', label: 'Image reference', required: true, wide: true, hint: 'Managed servers require a SHA-256 digest.' },
    { key: 'cpu', label: 'CPU cores', kind: 'number', min: 1, max: 255, default: 2, required: true },
    { key: 'memory_mb', label: 'Memory (MB)', kind: 'number', min: 64, max: 1048576, default: 2048, required: true },
    { key: 'disk_mb', label: 'Disk (MB)', kind: 'number', min: 1, default: 4096 },
    { key: 'policy_id', label: 'Network policy', kind: 'select', required: true, options: options(policies.data) },
    { key: 'idle_seconds', label: 'Idle timeout (seconds)', kind: 'number', min: 0 },
    { key: 'lifetime_seconds', label: 'Maximum lifetime (seconds)', kind: 'number', min: 0 },
    { key: 'command', label: 'Startup command and arguments', kind: 'lines', wide: true, hint: 'Enter the executable and each argument on its own line.' },
    { key: 'env', label: 'Environment variables', kind: 'json', wide: true },
    { key: 'secret_ids', label: 'Bound secrets', kind: 'choices', options: options(secrets.data) },
    { key: 'models', label: 'Gateway models', kind: 'choices', options: options(models.data) },
    { key: 'allow_broad_internet', label: 'Allow broad Internet access', kind: 'check', hint: 'Personal keys for unconfigured providers may be usable with this override.' },
    ...grants,
  ]
  return <div className="page-stack">
    <PageHeading title="Templates" description="Set the image, resource limits, and access rules for future sandbox launches." />
    {!policies.isPending && !policies.error && !policies.data?.length &&
      <div className="callout inline-callout">Create a network policy before adding your first template.<Link href="/policies" className="text-link">Go to policies</Link></div>}
    <ResourceManager<Template> endpoint="/templates" restartKind="templates" title="Template library" single="template" fields={() => fields}
      columns={[
        { accessorKey: 'name', header: 'Template', cell: ({ row }) => <span className="actions"><strong>{row.original.name}</strong>{row.original.allow_broad_internet && <Badge tone="amber">Broad internet</Badge>}</span> },
        { accessorKey: 'version', header: 'Version', cell: ({ row }) => <Badge>v{row.original.version}</Badge> },
        { accessorKey: 'image', header: 'Image', cell: ({ row }) => <code className="truncate-code" title={row.original.image}>{row.original.image}</code> },
        { accessorKey: 'cpu', header: 'CPU', cell: ({ row }) => row.original.cpu + ' vCPU' },
        { accessorKey: 'memory_mb', header: 'Memory', cell: ({ row }) => memory(row.original.memory_mb) },
      ]}
    />
  </div>
}

export function Secrets() {
  return <div className="page-stack">
    <PageHeading title="Secrets" description="Bind write-only credentials to specific destination hosts." />
    <ResourceManager<Secret> endpoint="/secrets" restartKind="secrets" title="Secret store" single="secret" fields={(editing) => [
      name,
      { key: 'env', label: 'Environment variable', required: true },
      { key: 'hosts', label: 'Allowed hosts', kind: 'list', required: true, wide: true, hint: 'An allowed destination can receive and disclose the credential. Enter exact domain names separated by commas.' },
      { key: 'value', label: editing ? 'New secret value' : 'Secret value', kind: 'password', required: !editing, wide: true, hint: editing ? 'Leave blank to retain the current value.' : undefined },
    ]} columns={[
      { accessorKey: 'name', header: 'Secret' },
      { accessorKey: 'version', header: 'Version', cell: ({ row }) => <Badge>v{row.original.version}</Badge> },
      { accessorKey: 'env', header: 'Environment variable', cell: ({ row }) => <code>{row.original.env}</code> },
      { id: 'hosts', header: 'Allowed hosts', cell: ({ row }) => row.original.hosts?.join(', ') || '—' },
    ]} help={<p className="panel-note"><KeyRound size={15} /> Running sandboxes keep their current secret versions until they stop.</p>} />
  </div>
}

export function Models() {
  const { api, user } = useDashboard()
  const cache = useQueryClient()
  const projected = useResource<Model[]>('/models', { enabled: !user.admin, interval: 15000 })
  const overview = useResource<Overview>('/overview', { enabled: user.admin })
  const demo = overview.data?.runtime === 'demo'
  const providers = useResource<Provider[]>('/providers', { enabled: user.admin })
  const grants = useGrantFields()
  const probe = useMutation({
    mutationFn: (id: string) => api.request('/models/' + identifier(id) + '/probe', { method: 'POST' }),
    onSuccess: () => void cache.invalidateQueries({ queryKey: ['/models'] }),
  })
  const providerName = (id: string) => providers.data?.find((provider) => provider.id === id)?.name ?? id
  const baseColumns: ColumnDef<Model>[] = [
    { accessorKey: 'name', header: 'Model', cell: ({ row }) => <strong>{row.original.name}</strong> },
    { accessorKey: 'used', header: 'Tokens used / limit', cell: ({ row }) => allowance(row.original.used, row.original.daily_limit) },
    { accessorKey: 'requests_used', header: 'Requests used / limit', cell: ({ row }) => allowance(row.original.requests_used, row.original.request_limit) },
  ]

  return <div className="page-stack">
    <PageHeading title="Models" description={(user.admin ? 'Manage model grants and limits. ' : '') +
      'Your usage covers the last 24 hours, including pending token reservations.'} />
    <ErrorMessage error={probe.error} />
    {probe.isSuccess && <p className="callout" role="status">Probe completed. Model enforcement status refreshed.</p>}
    {user.admin ? <>
      {!providers.isPending && !providers.error && !providers.data?.length &&
        <div className="callout inline-callout">Add a provider before configuring your first model.<Link href="/gateway" className="text-link">Go to gateway</Link></div>}
      <ResourceManager<Model> endpoint="/models" title="Model catalog" single="model" fields={(editing) => [
        name,
        { key: 'provider_id', label: 'Provider', kind: 'select', required: true, options: options(providers.data),
          hint: demo ? 'In demo mode, probing is manual.' : 'On the live runtime, saving automatically probes enabled providers with sample requests that may incur charges.' },
        { key: 'upstream', label: 'Upstream model name', required: true },
        { key: 'daily_limit', label: '24-hour token limit', kind: 'number', min: 0, default: 0,
          hint: demo && !editing?.enforceable ? 'Save with zero before manually probing a new model.' : 'Zero means unlimited.' },
        { key: 'request_limit', label: '24-hour request limit', kind: 'number', min: 0, hint: 'Zero means unlimited.' },
        { key: 'minimum_output', label: 'Minimum output tokens', kind: 'number', min: 1, max: 4096 },
        ...grants,
      ]} columns={[
        ...baseColumns,
        { accessorKey: 'provider_id', header: 'Provider', cell: ({ row }) => providerName(row.original.provider_id) },
        { accessorKey: 'enforceable', header: 'Token enforcement', cell: ({ row }) => <Badge tone={row.original.enforceable ? 'green' : 'neutral'}>
          {row.original.enforceable ? 'Verified' : 'Unverified'}
        </Badge> },
      ]} extraActions={(model) => <Button size="sm" variant="secondary" disabled={probe.isPending} onClick={() => probe.mutate(model.id)}>
        <FlaskConical size={14} /> Probe
      </Button>} />
    </> : <Panel title="Granted models">
      <ErrorMessage error={projected.error} retry={() => void projected.refetch()} />
      {projected.isPending ? <Loading /> : projected.data && <DataTable data={granted(projected.data, user)} columns={baseColumns} empty="No models granted" label="Granted models" />}
    </Panel>}
  </div>
}

export function Gateway() {
  const { api } = useDashboard()
  const cache = useQueryClient()
  const query = useResource<GatewayData>('/gateway', { interval: 6000 })
  const [revoke, setRevoke] = useState<string | null>(null)
  const mutation = useMutation({
    mutationFn: (id: string) => api.request('/gateway/sessions/' + identifier(id), { method: 'DELETE' }),
    onSuccess: () => { setRevoke(null); void cache.invalidateQueries({ queryKey: ['/gateway'] }); void cache.invalidateQueries({ queryKey: ['/sandboxes'] }) },
  })
  const data = query.data
  return <div className="page-stack">
    <PageHeading title="Gateway" description="Monitor LLM forwarding and manage OpenAI-compatible providers." />
    <Panel title="Listener health" icon={<Radio size={17} />} action={data && <Badge tone={data.healthy ? 'green' : 'amber'}>
      <span className="status-dot" />{data.healthy ? 'Online' : 'Offline'}
    </Badge>}>
      <ErrorMessage error={query.error} retry={() => void query.refetch()} />
      {query.isPending ? <Loading /> : data && <dl className="details-grid gateway-metrics">
        <div><dt>Requests (last 60 seconds)</dt><dd>{count(data.requests_last_minute)}</dd></div>
        <div><dt>Requests (last 24 hours)</dt><dd>{number.format(data.requests)}</dd></div>
        <div><dt>Errors (last 24 hours)</dt><dd>{number.format(data.errors)}</dd></div>
        <div><dt>Active sessions</dt><dd>{number.format(data.sessions.length)}</dd></div>
      </dl>}
    </Panel>
    {data?.models_with_drift?.length ? <div className="callout warning-callout">Provider behavior changed for {data.models_with_drift.join(', ')}.</div> : null}
    <Panel title="Active sessions" icon={<Activity size={17} />}>
      {data?.sessions.length ? <DataTable data={data.sessions} label="Gateway sessions" empty="No active gateway sessions" columns={[
        { accessorKey: 'sandbox', header: 'Sandbox' },
        { accessorKey: 'model', header: 'Model' },
        { accessorKey: 'used', header: 'Tokens used (last 24 hours)', cell: ({ row }) => number.format(row.original.used) },
        { id: 'actions', header: 'Actions', cell: ({ row }) => <Button size="sm" variant="secondary"
          onClick={() => { mutation.reset(); setRevoke(row.original.id) }}><ShieldOff size={15} /> Revoke</Button> },
      ]} /> : <Empty title="No active gateway sessions" />}
    </Panel>
    <ResourceManager<Provider> endpoint="/providers" restartKind="providers" title="Providers" single="provider"
      fields={(editing) => [
        name, { key: 'url', label: 'Base URL', kind: 'url', required: true },
        { key: 'key', label: editing ? 'New API key' : 'API key', kind: 'password', required: !editing, wide: true,
          hint: editing ? 'A new key is required when the base URL changes.' : undefined },
        { key: 'enabled', label: 'Enable provider', kind: 'check', default: true },
      ]}
      columns={[
        { accessorKey: 'name', header: 'Provider' },
        { accessorKey: 'url', header: 'Base URL', cell: ({ row }) => <code>{row.original.url}</code> },
        { accessorKey: 'enabled', header: 'Status', cell: ({ row }) => <Badge tone={row.original.enabled ? 'green' : 'neutral'}>{row.original.enabled ? 'Enabled' : 'Disabled'}</Badge> },
      ]} />
    <Modal open={revoke !== null} onOpenChange={(open) => { if (!open) setRevoke(null) }}
      title="Revoke gateway session" description="Stop the sandbox, close its gateway session, and interrupt requests in progress.">
      <ErrorMessage error={mutation.error} />
      <div className="form-footer"><Button variant="danger" disabled={mutation.isPending} onClick={() => revoke && mutation.mutate(revoke)}>Revoke and stop sandbox</Button></div>
    </Modal>
  </div>
}
