import { useQuery } from '@tanstack/react-query'
import type { ColumnDef } from '@tanstack/react-table'
import { ClipboardList, Search } from 'lucide-react'
import { useState } from 'react'
import { DataTable } from '@/components/data-table'
import { Button } from '@/components/ui/button'
import { Badge, ErrorMessage, Loading, PageHeading, Panel } from '@/components/ui/display'
import { Input } from '@/components/ui/form'
import { ApiError, type AuditEvent } from '@/lib/api'
import { useDashboard } from '@/lib/dashboard'
import { dateTime } from '@/lib/utils'

const pageSize = 50
const searchLimit = 256

const columns: ColumnDef<AuditEvent>[] = [
  { accessorKey: 'time', header: 'Time', cell: ({ row }) => <time>{dateTime(row.original.time)}</time> },
  { accessorKey: 'actor', header: 'Actor', cell: ({ row }) => row.original.actor || row.original.username || '—' },
  { accessorKey: 'action', header: 'Action', cell: ({ row }) => <code>{row.original.action || '—'}</code> },
  { accessorKey: 'outcome', header: 'Outcome', cell: ({ row }) => <Badge tone={row.original.outcome === 'deny' ? 'amber' : 'neutral'}>{row.original.outcome || '—'}</Badge> },
  { accessorKey: 'target', header: 'Target', cell: ({ row }) => <code className="truncate-code" title={row.original.target}>{row.original.target || '—'}</code> },
  { accessorKey: 'reason', header: 'Reason', cell: ({ row }) => String(row.original.reason ?? row.original.detail ?? '—') },
  { id: 'versions', header: 'Versions', cell: ({ row }) => {
    const versions = row.original.versions
    const refs = versions && typeof versions === 'object' && !Array.isArray(versions)
      ? Object.entries(versions).filter(([, reference]) => typeof reference === 'string') : []
    return refs.length ? <ul role="list" className="grid gap-1 wrap-anywhere">
      {refs.map(([kind, reference]) => <li key={kind}>{kind} <code>{reference}</code></li>)}
    </ul> : '—'
  } },
]

export function Audit() {
  const { api } = useDashboard()
  const [draft, setDraft] = useState('')
  const [{ query, before }, setPage] = useState<{ query: string; before?: string }>({ query: '' })
  const term = draft.trim()
  const invalid = Array.from(term).length > searchLimit
  // Use one extra result to detect whether the current page has a successor.
  const params = new URLSearchParams({ limit: String(pageSize + 1) })
  if (query) params.set('q', query)
  if (before) params.set('before', before)
  const log = useQuery({
    queryKey: ['/audit', location.origin, query, before],
    queryFn: ({ signal }) => api.request<AuditEvent[]>('/audit?' + params, { signal }),
    staleTime: 0,
    refetchInterval: before || query ? false : 10000,
    refetchOnWindowFocus: !query,
  })
  const expired = before !== undefined && log.error instanceof ApiError && log.error.status === 400
  const events = expired ? undefined : log.data?.slice(0, pageSize)
  const olderCursor = (log.data?.length ?? 0) > pageSize ? events?.at(-1)?.id : undefined

  return <div className="page-stack">
    <PageHeading title="Audit" description="Search administrative activity, access decisions, and sandbox events." />
    <Panel title="Event log" icon={<ClipboardList size={17} />}
      action={<span role="status">{events && <Badge>Showing {events.length} {events.length === 1 ? 'event' : 'events'}</Badge>}</span>}>
      <form className="filter-bar" role="search" aria-label="Audit events" onSubmit={(event) => {
        event.preventDefault()
        if (invalid) return
        if (term === query && !before) void log.refetch()
        else setPage({ query: term })
      }}>
        <label className="search-field"><Search size={16} aria-hidden="true" />
          <Input type="search" aria-label="Search audit events" placeholder="Search events…"
            aria-invalid={invalid || undefined} aria-describedby={invalid ? 'audit-search-limit' : undefined}
            value={draft} onChange={(event) => setDraft(event.target.value)} />
        </label>
        <Button type="submit" disabled={invalid}>Search</Button>
        <Button variant="ghost" disabled={!draft && !query} onClick={() => {
          setDraft('')
          setPage({ query: '' })
        }}>Reset search</Button>
      </form>
      {invalid && <p className="panel-note" id="audit-search-limit" role="alert">Enter up to {searchLimit} characters.</p>}
      <ErrorMessage error={log.error} retry={expired ? undefined : () => void log.refetch()} />
      {log.isPending ? <Loading>Loading audit events…</Loading> : events &&
        <DataTable data={events} label="Audit event log" empty={query ? 'No matching events' : 'No audit events'} columns={columns} />}
      <nav className="panel-body actions justify-end border-t border-border" aria-label="Audit event pages">
        <Button variant="secondary" size="sm" disabled={!before} onClick={() => setPage({ query })}>Newest events</Button>
        <Button variant="secondary" size="sm" disabled={olderCursor === undefined}
          onClick={() => setPage({ query, before: String(olderCursor) })}>Older events</Button>
      </nav>
    </Panel>
  </div>
}
