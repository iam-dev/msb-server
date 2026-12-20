import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { ColumnDef } from '@tanstack/react-table'
import { ArrowLeft, Box, Clock, Folder, Play, Plus, RotateCcw, Search, ShieldCheck, Square, Terminal as TerminalIcon, Trash2 } from 'lucide-react'
import { lazy, Suspense, useState } from 'react'
import { ApiError, type GatewayRefusal, type Model, type NewSandbox, type Overview, type Rule, type Sandbox, type Template, identifier } from '@/lib/api'
import { granted, Link, sandboxAvailability, useDashboard, useResource, visibleSandboxes } from '@/lib/dashboard'
import { dateTime, memory, number } from '@/lib/utils'
import { DataTable } from '@/components/data-table'
import { restartOutdatedPath, useSandboxBatch } from '@/components/sandbox-batch'
import { SandboxFiles } from '@/components/files'
import { SandboxForm } from '@/components/sandbox-form'
import { SandboxState, SandboxTable } from '@/components/sandbox-table'
import { Button } from '@/components/ui/button'
import { Badge, Empty, ErrorMessage, Loading, PageHeading, Panel } from '@/components/ui/display'
import { Modal } from '@/components/ui/dialog'
import { Input, Select } from '@/components/ui/form'
import { RuntimeNotice } from './overview'

const Terminal = lazy(() => import('@/components/terminal'))

export function Sandboxes() {
  const { api, mode, user, path, navigate } = useDashboard()
  const cache = useQueryClient()
  const [search, setSearch] = useState('')
  const [state, setState] = useState('')
  const rows = useResource<Sandbox[]>('/sandboxes', { interval: 5000 })
  const overview = useResource<Overview>('/overview', { interval: 8000 })
  const availability = sandboxAvailability(mode, overview.error ? undefined : overview.data)
  const canRestart = user.admin && availability.demo && availability.inventoryReady
  const restart = useSandboxBatch('restart', canRestart)
  const isCreate = path.includes('?create=1') && availability.create
  const templates = useResource<Template[]>('/templates', { enabled: isCreate })
  const models = useResource<Model[]>('/models', { enabled: isCreate })
  const create = useMutation({
    mutationFn: (value: NewSandbox) => api.request<Sandbox>('/sandboxes', { method: 'POST', json: value }),
    onSettled: () => {
      void cache.invalidateQueries({ queryKey: ['/sandboxes'] })
      void cache.invalidateQueries({ queryKey: ['/overview'] })
    },
  })
  function closeCreate() {
    if (create.isPending) void rows.refetch()
    create.reset()
    navigate('/sandboxes')
  }
  const launchableTemplates = granted(templates.data ?? [], user).filter((template) =>
    availability.demo || (!template.models?.length && !template.secret_ids?.length),
  )
  const list = visibleSandboxes(rows.data ?? [], user)
  const filtered = list.filter((entry) => {
    const searchText = [entry.name, entry.image, entry.template, entry.model, user.admin ? entry.username : ''].join(' ').toLowerCase()
    return (!state || entry.state === state) && searchText.includes(search.trim().toLowerCase())
  })

  return <div className="page-stack">
    <PageHeading title="Sandboxes" description="Create, inspect, and operate isolated workspaces."
      actions={<>
        {canRestart && list.some((item) => item.state === 'running' && item.outdated) &&
          <Button variant="secondary" disabled={restart.pending}
            onClick={() => restart.ask(restartOutdatedPath(),
              'Restart all running out-of-date sandboxes on this instance? Their active sessions will be interrupted.')}
          ><RotateCcw size={15} />{restart.label}</Button>}
        {availability.create && <Button onClick={() => { create.reset(); navigate('/sandboxes?create=1') }}><Plus size={16} /> New sandbox</Button>}
      </>} />
    {restart.feedback}
    {overview.data?.runtime === 'demo' && <p className="callout">Demo simulator. Sandbox operations use an in-memory runtime.</p>}
    {overview.data && <RuntimeNotice data={overview.data} local={mode === 'local'} />}
    <ErrorMessage error={overview.error} retry={() => void overview.refetch()} />
    <Panel title="Sandbox inventory" icon={<Box size={17} />} action={<Badge>{number.format(list.length)} total</Badge>}>
      <div className="filter-bar">
        <label className="search-field"><Search size={16} /><Input aria-label="Filter sandboxes" placeholder="Filter sandboxes…" value={search} onChange={(event) => setSearch(event.target.value)} /></label>
        <Select className="filter-select" aria-label="Filter by sandbox state" value={state} onChange={(event) => setState(event.target.value)}>
          <option value="">All states</option>
          {[...new Set(list.map((item) => item.state))].map((value) => <option key={value} value={value}>{value}</option>)}
        </Select>
      </div>
      <ErrorMessage error={rows.error} retry={() => void rows.refetch()} />
      {rows.isPending ? <Loading /> : rows.data && <SandboxTable data={filtered} showOwner={mode === 'server' && user.admin} />}
    </Panel>
    <Modal open={isCreate} onOpenChange={(open) => { if (!open) closeCreate() }}
      title="Create sandbox" description="Start an isolated workspace from a granted template.">
      <ErrorMessage error={create.error || templates.error || models.error} />
      {create.isPending && <div className="callout inline-callout">
        <span role="status">To cancel this launch, open the sandbox from inventory while it is starting.</span>
        <Button size="sm" variant="secondary" onClick={closeCreate}>View sandbox inventory</Button>
      </div>}
      {templates.isPending ? <Loading /> : <SandboxForm
        local={mode === 'local'} templates={launchableTemplates} models={granted(models.data ?? [], user)}
        busy={create.isPending} onSubmit={(value) => create.mutate(value, {
          onSuccess: (sandbox) => {
            if (location.pathname.replace(/\/$/, '') === '/sandboxes' && location.search.includes('?create=1')) {
              navigate(sandbox?.id ? '/sandboxes/' + identifier(sandbox.id) : '/sandboxes')
            }
          },
        })}
      />}
    </Modal>
  </div>
}

const detailViews = [
  { label: 'Details', icon: Box },
  { label: 'Terminal', icon: TerminalIcon },
  { label: 'Files', icon: Folder },
  { label: 'Logs', icon: Clock },
  { label: 'Policy', icon: ShieldCheck },
  { label: 'Usage', icon: undefined },
] as const

export function SandboxDetail({ id }: { id: string }) {
  const { api, navigate, user, mode } = useDashboard()
  const cache = useQueryClient()
  const [tab, setTab] = useState<(typeof detailViews)[number]['label']>('Details')
  const [deleting, setDeleting] = useState(false)
  const endpoint = '/sandboxes/' + identifier(id)
  const result = useResource<Sandbox>(endpoint, { interval: 5000 })
  const overview = useResource<Overview>('/overview', { interval: 8000 })
  const { inventoryReady, demo } = sandboxAvailability(mode, overview.error ? undefined : overview.data)
  const refresh = () => Promise.all([
    cache.invalidateQueries({ queryKey: [endpoint] }),
    cache.invalidateQueries({ queryKey: ['/sandboxes'] }),
    cache.invalidateQueries({ queryKey: ['/overview'] }),
  ])
  const change = useMutation({
    mutationFn: (action: 'start' | 'stop' | 'delete') => action === 'delete'
      ? api.request(endpoint, { method: 'DELETE' })
      : api.request(endpoint + '/' + action, { method: 'POST' }),
    onSuccess: (_, action) => {
      void refresh()
      if (action === 'delete') navigate('/sandboxes')
    },
  })
  const cancel = useMutation({
    mutationFn: (launchId: string) => api.request<{ cancel_requested: true }>(endpoint + '/cancel', {
      method: 'POST', json: { launch_id: launchId },
    }),
    onSuccess: () => {
      if (change.variables === 'start') change.reset()
    },
    onSettled: refresh,
  })
  const missing = result.error instanceof ApiError && result.error.status === 404
  const sandbox = !missing && result.data && visibleSandboxes([result.data], user)[0]
  if (!sandbox) return <div className="page-stack">
    <Button asChild size="sm" variant="ghost"><Link href="/sandboxes"><ArrowLeft size={16} /> Sandboxes</Link></Button>
    {result.isPending ? <Loading /> : result.error && !missing ? <ErrorMessage error={result.error} retry={() => void result.refetch()} />
      : <Empty title="Sandbox unavailable" />}
  </div>

  const running = sandbox.state === 'running'
  const launchId = sandbox.state === 'starting' && !sandbox.external && (user.admin || sandbox.owner === user.id)
    ? sandbox.launch_id : undefined
  const cancellationRequested = launchId && cancel.isSuccess && launchId === cancel.variables
  const stopped = sandbox.state === 'stopped' || sandbox.state === 'error'
  const quarantined = sandbox.state === 'quarantined' || sandbox.quarantined === true
  const startable = inventoryReady && !quarantined && stopped && (demo || (mode === 'local' && sandbox.external))
  const removable = inventoryReady && (quarantined ? user.admin && sandbox.confirmed_stopped === true : stopped)
  const diskOnly = ['stopped', 'error', 'failed'].includes(sandbox.state)
  const cpu = sandbox.cpu == null ? undefined : number.format(sandbox.cpu) + ' vCPU'
  const ram = sandbox.memory_mb == null ? undefined : memory(sandbox.memory_mb)
  const access = sandbox.last_admin_access
  const secretVersions = user.admin && sandbox.secret_versions
    ? Object.entries(sandbox.secret_versions).map(([id, version]) => id + ' · v' + version).join(', ') || 'None'
    : undefined

  return <div className="page-stack">
    <div><Button asChild size="sm" variant="ghost"><Link href="/sandboxes"><ArrowLeft size={16} /> Sandboxes</Link></Button></div>
    <PageHeading title={sandbox.name} description={[sandbox.template, sandbox.image].filter(Boolean).join(' · ') || 'Sandbox details'}
      actions={<>
        {startable && <Button disabled={change.isPending || cancel.isPending} onClick={() => change.mutate('start')}><Play size={16} /> Start sandbox</Button>}
        {launchId && !cancellationRequested && <Button key={launchId} variant="secondary" disabled={cancel.isPending} onClick={() => cancel.mutate(launchId)}>
          <Square size={15} /> {cancel.isPending ? 'Cancelling…' : 'Cancel launch'}
        </Button>}
        {running && <Button variant="secondary" disabled={change.isPending} onClick={() => change.mutate('stop')}><Square size={15} /> Stop sandbox</Button>}
        {removable && <Button variant="secondary" disabled={change.isPending} onClick={() => { change.reset(); setDeleting(true) }}><Trash2 size={15} /> Delete sandbox</Button>}
      </>} />
    <div className="actions"><SandboxState state={sandbox.state} />
      {sandbox.outdated && <Badge tone="amber">Out of date</Badge>}
      {sandbox.external && <Badge>External</Badge>}
    </div>
    {!deleting && <ErrorMessage error={change.error || result.error || overview.error} />}
    <ErrorMessage error={cancel.error} />
    {(cancellationRequested || (sandbox.state === 'stopping' && !sandbox.external)) && <p className="callout" role="status">
      Sandbox cleanup is in progress.
    </p>}
    {overview.data?.inventory_trusted === false && <RuntimeNotice data={overview.data} local={mode === 'local'} />}
    {inventoryReady && !demo && stopped && !startable && <p className="callout warning-callout">
      Managed restarts require live proof approval.
    </p>}
    {access && <div className="callout inline-callout">
      <span><strong>Last administrator access</strong> · {access.by} · <code>{access.action}</code></span>
      <time>{dateTime(access.time)}</time>
    </div>}
    <div className="detail-tabs" aria-label="Sandbox views" role="group">
      {detailViews.map(({ label, icon: Icon }) => <button key={label} type="button" aria-pressed={tab === label} onClick={() => setTab(label)}>{Icon && <Icon size={16} />}{label}</button>)}
    </div>
    {tab === 'Details' && <Panel title="Launch details"><dl className="details-grid">
      <Detail term="Sandbox ID" value={sandbox.id} />
      {mode === 'server' && <Detail term="Owner" value={sandbox.username || sandbox.owner} />}
      <Detail term="Template" value={sandbox.template} />
      <Detail term="Template ID" value={sandbox.template_id} />
      <Detail term="Template version" value={sandbox.template_version} />
      <Detail term="Policy ID" value={sandbox.policy_id} />
      <Detail term="Policy version" value={sandbox.policy_version} />
      <Detail term="Image" value={sandbox.image} />
      <Detail term="Image digest" value={sandbox.image_digest} />
      <Detail term="Session generation" value={sandbox.session_generation ?? sandbox.generation} />
      <Detail term="Runtime version" value={sandbox.runtime_version ?? sandbox.microsandbox_version} />
      <Detail term="Admission decision" value={sandbox.admission_decision} />
      {sandbox.started_at != null && <Detail term="Admission time" value={dateTime(sandbox.started_at)} />}
      {sandbox.launch_network_generation != null && <Detail term="Network generation at launch" value={sandbox.launch_network_generation} />}
      {secretVersions && <Detail term="Secret versions" value={secretVersions} />}
      {sandbox.idle_seconds != null && <Detail term="Idle timeout" value={sandbox.idle_seconds ? number.format(sandbox.idle_seconds) + ' s' : 'Off'} />}
      {sandbox.lifetime_seconds != null && <Detail term="Maximum lifetime" value={sandbox.lifetime_seconds ? number.format(sandbox.lifetime_seconds) + ' s' : 'Off'} />}
      <Detail term="CPU" value={cpu} />
      <Detail term="Memory" value={ram} />
      <Detail term="Disk reservation" value={typeof sandbox.disk_mb === 'number' ? memory(sandbox.disk_mb) : undefined} />
    </dl></Panel>}
    {tab === 'Terminal' && (running
      ? <Suspense fallback={<Loading />}><Terminal endpoint={endpoint + '/terminal'} /></Suspense>
      : <Panel title="Terminal"><Empty title="Start the sandbox to open a terminal" /></Panel>)}
    {tab === 'Files' && (running
      ? <SandboxFiles key={sandbox.generation ?? 0} sandbox={id} generation={sandbox.generation ?? 0} />
      : <Panel title="Files"><Empty title="Start the sandbox to browse files" /></Panel>)}
    {tab === 'Logs' && <SandboxLogs endpoint={endpoint} />}
    {tab === 'Policy' && <SandboxPolicy sandbox={sandbox} />}
    {tab === 'Usage' && <Panel title="Sandbox usage"><dl className="details-grid">
      <Detail term="Active model" value={sandbox.model} />
      <Detail term="Gateway requests" value={sandbox.requests ?? sandbox.gateway_requests} />
      <Detail term="Input tokens" value={sandbox.input_tokens} />
      <Detail term="Output tokens" value={sandbox.output_tokens} />
      <Detail term="Reserved CPU" value={diskOnly ? '0 vCPU' : cpu} />
      <Detail term="Reserved memory" value={diskOnly ? '0 MB' : ram} />
      <Detail term="Reserved disk" value={typeof sandbox.disk_mb === 'number' ? memory(sandbox.disk_mb) : undefined} />
    </dl></Panel>}
    <Modal open={deleting} onOpenChange={setDeleting} title="Delete sandbox"
      description={'Permanently remove ' + sandbox.name + ' and its files?'}>
      <ErrorMessage error={change.error} />
      <div className="form-footer"><Button variant="danger" disabled={!removable || change.isPending} onClick={() => change.mutate('delete')}>Delete sandbox</Button></div>
    </Modal>
  </div>
}

function Detail({ term, value }: { term: string; value: unknown }) {
  return <div><dt>{term}</dt><dd>{typeof value === 'string' || typeof value === 'number' ? value || (value === 0 ? '0' : '—') : '—'}</dd></div>
}

const refusalColumns: ColumnDef<GatewayRefusal>[] = [
  { accessorKey: 'time', header: 'Time', enableSorting: false,
    cell: ({ row }) => <time>{dateTime(row.original.time)}</time> },
  { accessorKey: 'reason', header: 'Reason', enableSorting: false },
]

function SandboxLogs({ endpoint }: { endpoint: string }) {
  const { api } = useDashboard()
  const [follow, setFollow] = useState(true)
  const logRoute = endpoint + '/logs'
  const refusalRoute = endpoint + '/gateway-refusals'
  const refresh = {
    refetchInterval: follow ? 3000 : false,
    refetchOnWindowFocus: follow,
    refetchOnReconnect: follow,
    retry: false,
  } as const
  const logs = useQuery({
    queryKey: [logRoute], queryFn: ({ signal }) => api.request<string>(logRoute, { response: 'text', signal }), ...refresh,
  })
  const refusals = useQuery({
    queryKey: [refusalRoute], queryFn: ({ signal }) => api.request<GatewayRefusal[]>(refusalRoute, { signal }), ...refresh,
  })
  const refreshLabel = follow ? 'Pause refresh' : 'Resume refresh'

  return <>
    <Panel title="Sandbox logs" description="Guest runtime output" action={
      <Button variant="secondary" size="sm" aria-label={`${refreshLabel} for logs and gateway refusals`}
        onClick={() => setFollow((value) => !value)}>{refreshLabel}</Button>
    }>
      {logs.isPending ? <Loading>Loading runtime logs…</Loading> : logs.error
        ? <ErrorMessage error={logs.error} retry={() => void logs.refetch()} />
        : logs.data ? <pre className="log-output">{logs.data}</pre> : <Empty title="No log output" />}
    </Panel>
    <Panel title="Gateway refusals" description="Refusals recorded by the server">
      {refusals.isPending ? <Loading>Loading gateway refusals…</Loading> : refusals.error
        ? <ErrorMessage error={refusals.error} retry={() => void refusals.refetch()} />
        : refusals.data.length > 0
          ? <DataTable data={refusals.data} label="Gateway refusals" empty="No gateway refusals" columns={refusalColumns} />
          : <Empty title="No gateway refusals" />}
    </Panel>
  </>
}

export function RuleList({ rules }: { rules: Rule[] }) {
  if (!rules.length) return <Empty title="No rules available" />
  return <ol className="rule-list-display">{rules.map((rule, index) => <li key={index}>
    <Badge tone={rule.action === 'allow' ? 'green' : 'amber'}>{rule.action}</Badge>
    <code>{rule.host}</code><code>{rule.protocol?.toUpperCase() || 'Any protocol'}</code><code>{rule.port || 'Any port'}</code>
  </li>)}</ol>
}

function SandboxPolicy({ sandbox }: { sandbox: Sandbox }) {
  const overview = useResource<Overview>('/overview')
  if (!sandbox.default) return <Panel title="Effective network rules"><Empty title="No launch policy recorded" /></Panel>
  const hosts = sandbox.blocked_hosts ?? []
  const providerBlocks = sandbox.provider_block_count ?? hosts.length
  const simulated = overview.data?.runtime === 'demo'
  return <Panel title="Effective network rules"
    description={simulated ? 'Configured rules for the demo simulator' : 'Rules recorded at launch'}
    action={<Badge tone={sandbox.default === 'deny' ? 'green' : 'amber'}>Default: {sandbox.default}</Badge>}>
    <div className="panel-body policy-layers">
      <h3>Mandatory rules</h3>
      <ul>
        <li>DNS is confined to the Microsandbox DNS gateway.</li>
        <li>Cloud metadata and loopback are blocked.</li>
        <li>Direct host access is blocked outside the DNS gateway{sandbox.model ? ' and the sandbox’s gateway listener' : ''}.</li>
        {providerBlocks > 0 && <li>{hosts.length ? 'Provider destinations are blocked: ' + hosts.join(', ') : 'Configured provider destinations are blocked.'}</li>}
      </ul>
    </div>
    <div className="panel-note">Template rules in evaluation order</div>
    <RuleList rules={sandbox.rules ?? []} />
  </Panel>
}
