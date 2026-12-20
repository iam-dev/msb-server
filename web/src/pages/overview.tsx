import {
  Activity, ArrowRight, Boxes, Cpu, Database, Gauge, HardDrive, MemoryStick, Plus, RefreshCw, ShieldAlert,
} from 'lucide-react'
import type { ReactNode } from 'react'
import type { Image, Model, Overview as OverviewData, Sandbox, Template } from '@/lib/api'
import { granted, Link, sandboxAvailability, useDashboard, useResource, visibleSandboxes } from '@/lib/dashboard'
import { bytes, dateTime, memory, number } from '@/lib/utils'
import { SandboxTable } from '@/components/sandbox-table'
import { Button } from '@/components/ui/button'
import { Badge, Empty, ErrorMessage, Loading, Panel } from '@/components/ui/display'

export function Overview() {
  const { mode, user } = useDashboard()
  const overview = useResource<OverviewData>('/overview', { interval: 8000 })
  const sandboxes = useResource<Sandbox[]>('/sandboxes', { interval: 8000 })
  const images = useResource<Image[]>('/images', { interval: 30000 })
  const models = useResource<Model[]>('/models', { interval: 30000 })
  const templates = useResource<Template[]>('/templates', { enabled: user.admin })
  const all = visibleSandboxes(sandboxes.data ?? [], user)
  const running = all.filter((sandbox) => sandbox.state === 'running')
  const data = overview.data
  const availability = sandboxAvailability(mode, overview.error ? undefined : data)
  const refusals = (data?.refusals ?? []).filter((item) => user.admin || item.username === user.username)
  const count = (value: number | undefined | null) => value == null ? '—' : number.format(value)

  return (
    <div className="overview page-stack">
      <section className="overview-intro">
        <div className="intro-copy">
          <div className="environment-label"><span className="status-dot" />{mode === 'local' ? 'Local instance' : 'Server instance'}{data?.runtime === 'demo' && ' · Demo simulator'}</div>
          <h1>Overview</h1>
          <p>Monitor sandbox activity, gateway health, and host capacity.</p>
        </div>
        <div className="intro-actions">
          <Button variant="secondary" onClick={() => {
            void Promise.all([overview.refetch(), sandboxes.refetch(), images.refetch(), models.refetch()])
          }}><RefreshCw size={15} /> Refresh</Button>
          {availability.create && <Button asChild><Link href="/sandboxes?create=1"><Plus size={16} /> New sandbox</Link></Button>}
        </div>
      </section>

      <ErrorMessage error={overview.error} retry={() => void overview.refetch()} />
      {data && <RuntimeNotice data={data} local={mode === 'local'} />}
      {user.admin && availability.create && templates.data?.length === 0 && <div className="callout inline-callout">
        <span>Set up a network policy and template to launch your first sandbox.</span>
        <Link href="/templates" className="text-link">Set up templates <ArrowRight size={14} /></Link>
      </div>}

      <section className="metrics" aria-label="Instance metrics">
        <Metric icon={<Activity size={18} />} title="Gateway" value={data ? data.gateway ? 'Online' : 'Offline' : '—'}
          detail={data ? <Badge tone={data.gateway ? 'green' : 'amber'}><span className="status-dot" />{data.gateway ? 'Accepting traffic' : 'Unavailable'}</Badge> : 'Awaiting status'} />
        <Metric icon={<Boxes size={18} />} title="Running sandboxes"
          value={count(user.admin ? data?.running : sandboxes.data && running.length)}
          detail={sandboxes.data ? count(all.length) + ' total sandboxes' : 'Awaiting sandbox inventory'} />
        <Metric icon={<Cpu size={18} />} title="Models"
          value={count(models.data && granted(models.data, user).length)}
          detail={user.admin ? 'Configured models' : 'Granted to this account'} />
        <Metric icon={<Database size={18} />} title="Cached images"
          value={count(images.data?.length)}
          detail={images.data ? bytes(images.data.reduce((total, image) => total + image.size, 0)) + ' on host disk' : 'Awaiting image inventory'} />
      </section>

      <Panel title="Host capacity" icon={<Gauge size={17} />} description="Live utilization and sandbox reservations"
        action={<Badge>{data ? data.runtime === 'demo' ? 'Demo runtime' : 'Microsandbox' : 'Awaiting host'}</Badge>}>
        {!data && overview.isPending ? <Loading /> : <div className="resource-grid">
          <Resource name="Processor" icon={<Cpu size={16} />}
            used={data?.cpu_percent != null ? count(data.cpu_percent) + '%' : '—'}
            reserved={data ? count(data.reserved_cpu) + (data.cpu_total == null ? '' : ' / ' + count(data.cpu_total)) + ' vCPU' : '—'}
            percent={data?.cpu_percent ?? undefined}
            reservedPercent={data?.cpu_total ? data.reserved_cpu / data.cpu_total * 100 : undefined} />
          <Resource name="Memory" icon={<MemoryStick size={16} />}
            used={data?.memory_used_mb != null ? memory(data.memory_used_mb) : '—'}
            reserved={data ? memory(data.reserved_memory_mb) + (data.memory_total_mb == null ? '' : ' / ' + memory(data.memory_total_mb)) : '—'}
            percent={data?.memory_total_mb && data.memory_used_mb != null ? data.memory_used_mb / data.memory_total_mb * 100 : undefined}
            reservedPercent={data?.memory_total_mb ? data.reserved_memory_mb / data.memory_total_mb * 100 : undefined} />
          <div className="resource-summary">
            <div className="resource-title"><HardDrive size={16} /><strong>Image storage</strong></div>
            <div className="storage-value">{images.data ? bytes(images.data.reduce((total, image) => total + image.size, 0)) : '—'}</div>
            <span>Cached image size{data?.reserved_disk_mb != null && ' · ' + memory(data.reserved_disk_mb) + ' reserved for sandboxes'}</span>
            <Link href="/images" className="text-link">View image cache <ArrowRight size={14} /></Link>
          </div>
        </div>}
      </Panel>

      <Panel title="Running sandboxes" icon={<Boxes size={17} />} description="Active sessions on this instance"
        action={<Button asChild size="sm" variant="secondary"><Link href="/sandboxes">View sandboxes <ArrowRight size={14} /></Link></Button>}>
        {sandboxes.isPending ? <Loading /> : sandboxes.error
          ? <ErrorMessage error={sandboxes.error} retry={() => void sandboxes.refetch()} />
          : <SandboxTable data={running.slice(0, 6)} showOwner={mode === 'server' && user.admin} compact />}
      </Panel>

      <Panel title="Recent refusals" icon={<ShieldAlert size={17} />} description="Denied sandbox and gateway requests"
        action={user.admin && <Button asChild size="sm" variant="secondary"><Link href="/audit">View audit <ArrowRight size={14} /></Link></Button>}>
        {overview.isPending ? <Loading /> : !data ? <Empty title="Refusals unavailable" /> : refusals.length ? (
          <ul className="event-list">{refusals.slice(0, 6).map((item, index) => <li key={index}>
            <span className="event-icon"><ShieldAlert size={15} /></span>
            <span className="event-copy"><strong>{item.reason}</strong><small>{item.username}</small></span>
            <time>{dateTime(item.time)}</time>
          </li>)}</ul>
        ) : <Empty title="No recent refusals" />}
      </Panel>

      {overview.dataUpdatedAt > 0 && <footer className="sync-status"><span className="status-dot" /> Updated {new Date(overview.dataUpdatedAt).toLocaleTimeString()}</footer>}
    </div>
  )
}

function Metric({ title, icon, value, detail }: {
  title: string; icon: ReactNode; value: string; detail: ReactNode
}) {
  return <article className="metric">
    <div className="metric-top"><span className="metric-icon">{icon}</span><span>{title}</span></div>
    <div className="metric-value">{value}</div>
    <div className="metric-detail">{detail}</div>
  </article>
}

function Resource({ name, icon, used, reserved, percent, reservedPercent }: {
  name: string; icon: ReactNode; used: string; reserved: string; percent?: number; reservedPercent?: number
}) {
  return <div className="resource">
    <div className="resource-title">{icon}<strong>{name}</strong></div>
    <UsageMeter label={name + ' actual use'} caption="Actual use" value={used} percent={percent} />
    <UsageMeter label={name + ' reserved'} caption="Reserved" value={reserved} percent={reservedPercent} muted />
  </div>
}

function UsageMeter({ label, caption, value, percent, muted }: {
  label: string; caption: string; value: string; percent?: number; muted?: boolean
}) {
  const bounded = percent === undefined ? 0 : Math.min(Math.max(percent, 0), 100)
  return <div className={'meter-block' + (muted ? ' meter-muted' : '')}>
    <div className="meter-label"><span>{caption}</span><strong>{value}</strong></div>
    <div className="meter" role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={bounded} aria-valuetext={value}>
      <div style={{ width: bounded + '%' }} />
    </div>
  </div>
}

export function RuntimeNotice({ data, local }: { data: OverviewData; local: boolean }) {
  if (data.inventory_trusted === false) return <p className="callout warning-callout">
    Runtime inventory is unavailable. Sandbox launches and restarts are paused.
  </p>
  if (data.runtime === 'microsandbox') return <p className="callout warning-callout">
    {local
      ? 'Fresh local sandboxes without gateway models or secrets can launch. Restarts, gateway access, and secrets require live proof approval.'
      : 'Managed sandbox launches, restarts, gateway access, and secrets require live proof approval.'}
  </p>
  return null
}
