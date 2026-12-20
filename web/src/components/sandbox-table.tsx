import type { ColumnDef } from '@tanstack/react-table'
import { Box } from 'lucide-react'
import type { Sandbox } from '@/lib/api'
import { identifier } from '@/lib/api'
import { Link } from '@/lib/dashboard'
import { Badge } from './ui/display'
import { DataTable } from './data-table'

export function SandboxState({ state }: { state: Sandbox['state'] }) {
  const tone = state === 'running' ? 'green'
    : state === 'starting' || state === 'stopping' ? 'amber'
    : state === 'quarantined' || state === 'error' || state === 'failed' ? 'red' : 'neutral'
  return <Badge tone={tone}><span className="status-dot" />{state}</Badge>
}

export function SandboxTable({ data, showOwner, compact = false }: { data: Sandbox[]; showOwner: boolean; compact?: boolean }) {
  const columns: ColumnDef<Sandbox>[] = [
    { accessorKey: 'name', header: 'Sandbox', cell: ({ row }) => <Link className="table-link" href={'/sandboxes/' + identifier(row.original.id)}>
      <Box size={16} /><span>{row.original.name}</span>
    </Link> },
    { accessorKey: 'state', header: 'State', cell: ({ row }) => <SandboxState state={row.original.state} /> },
  ]
  if (showOwner) columns.push({ accessorKey: 'username', header: 'Owner', cell: ({ row }) => row.original.username || row.original.owner })
  columns.push(
    { accessorKey: 'template', header: 'Template', cell: ({ row }) => row.original.template || '—' },
    { accessorKey: 'image', header: 'Image', cell: ({ row }) => <code className="truncate-code" title={row.original.image}>{row.original.image || '—'}</code> },
    { accessorKey: 'model', header: 'Model', cell: ({ row }) => row.original.model || '—' },
  )
  if (!compact) columns.push(
    { accessorKey: 'policy_version', header: 'Policy', cell: ({ row }) => row.original.policy_version ? 'v' + row.original.policy_version : '—' },
    { id: 'flags', header: 'Flags', cell: ({ row }) => <div className="actions">
      {row.original.outdated && <Badge tone="amber">Out of date</Badge>}
      {row.original.external && <Badge>External</Badge>}
      {!row.original.outdated && !row.original.external && '—'}
    </div> },
  )
  return <DataTable data={data} columns={columns} empty={compact ? 'No running sandboxes' : 'No sandboxes found'} label={compact ? 'Running sandboxes' : 'Sandboxes'} />
}
