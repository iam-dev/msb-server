import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { type Token, type User, identifier } from '@/lib/api'
import { useDashboard } from '@/lib/dashboard'
import { dateTime } from '@/lib/utils'
import { DataTable } from './data-table'
import { Button } from './ui/button'
import { Modal } from './ui/dialog'
import { Badge, Empty, ErrorMessage, Loading } from './ui/display'

const accountTokenPath = (id: string) => '/tokens?' + new URLSearchParams({ user_id: id })

export function useTokenRevocation(ownerId: string) {
  const { api, user } = useDashboard()
  const cache = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api.request('/tokens/' + identifier(id), { method: 'DELETE' }),
    onSuccess: async () => {
      await Promise.all([
        cache.invalidateQueries({ queryKey: [accountTokenPath(ownerId)] }),
        ownerId === user.id && cache.invalidateQueries({ queryKey: ['/tokens'] }),
      ])
    },
  })
}

function TokenTime({ value }: { value: number }) {
  return <time dateTime={new Date(value * 1000).toISOString()}>{dateTime(value)}</time>
}

export function TokenTable({ tokens, onRevoke }: { tokens: Token[]; onRevoke: (token: Token) => void }) {
  return <DataTable data={tokens} label="API tokens" empty="No API tokens" columns={[
    { accessorKey: 'name', header: 'Name' },
    { accessorKey: 'created_at', header: 'Created', cell: ({ row }) => <TokenTime value={row.original.created_at} /> },
    { accessorKey: 'expires_at', header: 'Expires', cell: ({ row }) => <TokenTime value={row.original.expires_at} /> },
    { accessorKey: 'last_used_at', header: 'Last used', cell: ({ row }) => row.original.last_used_at === null
      ? 'Never used' : <TokenTime value={row.original.last_used_at} /> },
    { id: 'actions', header: 'Actions', cell: ({ row }) => row.original.revoked_at !== null ? <Badge>Revoked</Badge> :
      <Button size="sm" variant="secondary" aria-label={'Revoke ' + row.original.name}
        onClick={() => onRevoke(row.original)}>Revoke</Button> },
  ]} />
}

export function AccountTokens({ account }: { account: User }) {
  const { api } = useDashboard()
  const path = accountTokenPath(account.id)
  const list = useQuery({
    queryKey: [path],
    queryFn: ({ signal }) => api.request<Token[]>(path, { signal }),
    refetchOnMount: 'always',
  })
  const revoke = useTokenRevocation(account.id)
  const [selected, setSelected] = useState<Token | null>(null)

  return <>
    <ErrorMessage error={list.error} retry={() => void list.refetch()} />
    {!list.isFetchedAfterMount || list.isPending ? <Loading /> : list.isSuccess && list.data.length ?
      <TokenTable tokens={list.data} onRevoke={(token) => { revoke.reset(); setSelected(token) }} /> :
      !list.error && <Empty title="No API tokens" />}
    <Modal open={selected !== null} onOpenChange={(open) => {
      if (!open) { setSelected(null); revoke.reset() }
    }} title="Revoke API token" description={`Revoke ${selected?.name} for ${account.username}? API clients using this token will lose access.`}>
      <ErrorMessage error={revoke.error} />
      {selected && <div className="form-footer">
        <Button variant="secondary" disabled={revoke.isPending} onClick={() => setSelected(null)}>Cancel</Button>
        <Button variant="danger" disabled={revoke.isPending} onClick={() =>
          revoke.mutate(selected.id, { onSuccess: () => setSelected(null) })
        }>Revoke token</Button>
      </div>}
    </Modal>
  </>
}
